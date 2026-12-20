use super::*;
use petgraph::{algo::kosaraju_scc, graph::DiGraph};
use std::collections::VecDeque;

#[derive(Serialize)]
pub(crate) struct Plan {
    proof_order: Vec<Group>,
    switch_order: Vec<String>,
    switch_cost_ns_per_second: Map<u64>,
    switch_refusals: Map<String>,
    switch_authorized: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    invalidation: Option<Changes>,
}
#[derive(Serialize)]
struct Group {
    members: Set,
    cycle: bool,
    depends_on: Set,
    status: Status,
    tested: bool,
    reason: String,
}
#[derive(Serialize)]
struct Changes {
    scope: &'static str,
    reason: &'static str,
    changed: Set,
    invalidated: Set,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Routes {
    revision: String,
    feature_id: String,
    measurements: Map<Measurement>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Measurement {
    route: String,
    qualified: bool,
    calls_per_second: u64,
    cost_ns: u64,
    budget_ns_per_second: u64,
}

fn load<T: serde::de::DeserializeOwned>(path: &str) -> Result<T, String> {
    let data = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
    serde_json::from_slice(&data).map_err(|e| format!("{path}: {e}"))
}

#[derive(Deserialize)]
struct Snapshot {
    catalog_version: Option<u32>,
    #[serde(default)]
    analysis_mode: AnalysisMode,
    #[serde(default)]
    resolution: Option<ResolutionSummary>,
    #[serde(flatten)]
    inventory: Inventory,
}

fn changes(
    s: &Inventory,
    analysis_mode: AnalysisMode,
    resolution: Option<&ResolutionSummary>,
    snap: Snapshot,
    engine: difference::Engine,
) -> Result<Changes, String> {
    if snap.catalog_version != Some(CATALOG_VERSION) {
        return Err(format!(
            "incompatible snapshot: expected catalog_version {CATALOG_VERSION}, got {:?}; regenerate snapshot",
            snap.catalog_version
        ));
    }
    if snap.analysis_mode != analysis_mode {
        return Err(format!(
            "incompatible snapshot: expected analysis_mode {:?}, got {:?}",
            analysis_mode, snap.analysis_mode
        ));
    }
    let old = snap.inventory;
    if old.schema != SCHEMA
        || old.package != s.package
        || old.target != s.target
        || old.revision != identity(&old.files)
        || old.feature_id != identity(&old.features)
    {
        return Err("incompatible snapshot: compare the same package, target and schema".into());
    }
    let all: Set = old.units.keys().chain(s.units.keys()).cloned().collect();
    let mut changed = Set::new();
    let mut shared = Vec::new();
    let mut pairs = Vec::new();
    for key in &all {
        if let (Some(a), Some(b)) = (old.units.get(key), s.units.get(key)) {
            shared.push(key);
            pairs.push((a.digest.as_str(), b.digest.as_str()));
            if a.dependencies == b.dependencies {
                continue;
            }
        }
        changed.insert(key.clone());
    }
    for (key, differs) in shared.into_iter().zip(engine.compare(&pairs)?) {
        if differs {
            changed.insert(key.clone());
        }
    }
    let widen = if old.feature_id != s.feature_id || old.default_features != s.default_features {
        Some("feature set changed")
    } else if old.configuration != s.configuration {
        Some("manifest, lock, build or module context changed")
    } else if analysis_mode == AnalysisMode::Syntax {
        if (s.incomplete || old.incomplete) && (s.revision != old.revision || !changed.is_empty()) {
            Some("possible hidden edges in old or new inventory")
        } else {
            None
        }
    } else {
        let old_hazards = snap
            .resolution
            .as_ref()
            .map(|r| !r.package_wide_hazards.is_empty())
            .unwrap_or(true);
        let new_hazards = resolution
            .map(|r| !r.package_wide_hazards.is_empty())
            .unwrap_or(true);
        if (old_hazards || new_hazards) && (s.revision != old.revision || !changed.is_empty()) {
            Some("package-wide unresolved hazard in old or new inventory")
        } else {
            None
        }
    };
    if let Some(reason) = widen {
        return Ok(Changes {
            scope: "package",
            reason,
            changed,
            invalidated: all,
        });
    }
    // A removed edge may be the only path back to a caller in the old snapshot.
    let mut callers: Map<Set> = Map::new();
    for (key, unit) in old.units.iter().chain(&s.units) {
        for dep in &unit.dependencies {
            callers.entry(dep.clone()).or_default().insert(key.clone());
        }
    }
    if analysis_mode == AnalysisMode::Metadata {
        if changed.is_empty() && s.revision == old.revision {
            return Ok(Changes {
                scope: "callers",
                reason: "changed units and their transitive callers in either snapshot",
                changed,
                invalidated: Set::new(),
            });
        }
        let catalog = catalog::catalog();
        let has_unknown = |unit: &Unit| {
            unit.findings
                .iter()
                .any(|f| catalog.get(f.rule.as_str()).map(|r| r.severity) == Some(Status::Unknown))
        };
        let uncertain: Set = all
            .iter()
            .filter(|k| {
                old.units.get(*k).is_some_and(has_unknown)
                    || s.units.get(*k).is_some_and(has_unknown)
            })
            .cloned()
            .collect();
        let mut invalidated = changed.clone();
        invalidated.extend(uncertain.iter().cloned());
        let mut queue: VecDeque<_> = invalidated.iter().cloned().collect();
        while let Some(k) = queue.pop_front() {
            for caller in callers.get(&k).into_iter().flatten() {
                if invalidated.insert(caller.clone()) {
                    queue.push_back(caller.clone())
                }
            }
        }
        if uncertain.is_empty() {
            return Ok(Changes {
                scope: "callers",
                reason: "changed units and their transitive callers in either snapshot",
                changed,
                invalidated,
            });
        }
        return Ok(Changes {
            scope: "callers_and_uncertain",
            reason: "changed units, units with unresolved edges/dispatch/macros, and their transitive callers",
            changed,
            invalidated,
        });
    }
    let mut invalidated = changed.clone();
    let mut queue: VecDeque<_> = changed.iter().cloned().collect();
    while let Some(k) = queue.pop_front() {
        for caller in callers.get(&k).into_iter().flatten() {
            if invalidated.insert(caller.clone()) {
                queue.push_back(caller.clone())
            }
        }
    }
    Ok(Changes {
        scope: "callers",
        reason: "changed units and their transitive callers in either snapshot",
        changed,
        invalidated,
    })
}

fn groups(s: &Inventory) -> Vec<Group> {
    let mut graph = DiGraph::<&str, ()>::new();
    let ids: Map<_> = s
        .units
        .keys()
        .map(|k| (k.clone(), graph.add_node(k)))
        .collect();
    for (key, unit) in &s.units {
        for dep in &unit.dependencies {
            graph.add_edge(ids[key], ids[dep], ());
        }
    }
    let mut components = Vec::new();
    let mut owner = Map::new();
    for nodes in kosaraju_scc(&graph) {
        let members: Set = nodes.iter().map(|idx| graph[*idx].to_owned()).collect();
        for key in &members {
            owner.insert(key.clone(), components.len());
        }
        components.push(members);
    }
    let mut reverse = vec![Vec::new(); components.len()];
    let mut remaining = Vec::new();
    let mut order = Vec::new();
    let mut ready = BTreeSet::new();
    let mut groups = Vec::new();
    // SCCs are emitted dependency-first. Propagate blockers before ranking ready groups.
    for (id, members) in components.iter().enumerate() {
        let mut status = Status::Supported;
        let mut tested = false;
        let mut cycle = false;
        let mut deps = BTreeSet::new();
        let mut width = 0;
        for key in members {
            let u = &s.units[key];
            status = status.max(u.status);
            tested |= !u.tested_by.is_empty();
            width += u.signature.len();
            for dep in &u.dependencies {
                let d = owner[dep];
                if d == id {
                    cycle = true
                } else {
                    deps.insert(d);
                }
            }
        }
        for &d in &deps {
            reverse[d].push(id);
            let g: &Group = &groups[d];
            status = status.max(g.status);
        }
        let depends_on = deps
            .iter()
            .map(|&d| components[d].first().unwrap().clone())
            .collect();
        let reason = format!(
            "{:?}, {} prerequisites, {} test calls, {} signature bytes",
            status,
            deps.len(),
            if tested { "direct" } else { "no observed" },
            width
        );
        let priority = (
            status,
            cycle,
            !tested,
            deps.len(),
            width,
            members.first().unwrap().clone(),
            id,
        );
        if deps.is_empty() {
            ready.insert(priority.clone());
        }
        order.push(priority);
        remaining.push(deps.len());
        groups.push(Group {
            members: members.clone(),
            cycle,
            depends_on,
            status,
            tested,
            reason,
        });
    }
    let mut out = Vec::new();
    let mut pending: Vec<_> = groups.into_iter().map(Some).collect();
    while let Some((_, _, _, _, _, _, id)) = ready.pop_first() {
        out.push(pending[id].take().unwrap());
        for &caller in &reverse[id] {
            remaining[caller] -= 1;
            if remaining[caller] == 0 {
                ready.insert(order[caller].clone());
            }
        }
    }
    out
}

pub(super) fn build(
    s: &Inventory,
    analysis_mode: AnalysisMode,
    resolution: Option<&ResolutionSummary>,
    since: Option<&str>,
    routes: Option<&str>,
    engine: difference::Engine,
) -> Result<Plan, String> {
    let invalidation = since
        .map(|path| changes(s, analysis_mode, resolution, load(path)?, engine))
        .transpose()?;
    let routes = routes.map(load::<Routes>).transpose()?;
    if let Some(r) = &routes
        && (r.revision != s.revision
            || r.feature_id != s.feature_id
            || r.measurements.keys().any(|k| !s.units.contains_key(k)))
    {
        return Err("route measurements do not match this revision, feature set or unit".into());
    }
    let proof_order = groups(s);
    let mut switch_refusals = Map::new();
    let mut ranked = Vec::new();
    let mut switch_cost_ns_per_second = Map::new();
    let mut eligible = Vec::new();
    let mut budget_rows = Vec::new();
    for group in &proof_order {
        for key in &group.members {
            let measurement = routes.as_ref().and_then(|r| r.measurements.get(key));
            let reason = match measurement {
                None => "no qualified caller route or measured cost",
                Some(m) if !m.qualified || m.route != "process" => {
                    "requires a qualified process route"
                }
                Some(_)
                    if s.incomplete
                        || group.cycle
                        || group.status != Status::Supported
                        || !s.units[key].exported =>
                {
                    "not a resolved supported public boundary"
                }
                Some(m) => {
                    eligible.push((key, m));
                    budget_rows.push((m.cost_ns, m.calls_per_second, m.budget_ns_per_second));
                    continue;
                }
            };
            switch_refusals.insert(key.clone(), reason.to_owned());
        }
    }
    for ((key, m), verdict) in eligible
        .into_iter()
        .zip(budget::classify(engine, &budget_rows)?)
    {
        match verdict {
            budget::Verdict::Missing => {
                switch_refusals.insert(key.clone(), "missing cost or call frequency".to_owned());
            }
            budget::Verdict::Within => {
                let cost = u128::from(m.cost_ns) * u128::from(m.calls_per_second);
                switch_cost_ns_per_second.insert(key.clone(), cost as u64);
                ranked.push((cost, key.clone()));
            }
            budget::Verdict::Exceeded => {
                switch_refusals.insert(
                    key.clone(),
                    "measured cost exceeds budget: keep inside a larger process".to_owned(),
                );
            }
        }
    }
    ranked.sort();
    Ok(Plan {
        proof_order,
        switch_order: ranked.into_iter().map(|(_, k)| k).collect(),
        switch_cost_ns_per_second,
        switch_refusals,
        switch_authorized: false,
        invalidation,
    })
}
impl Plan {
    pub(super) fn display(&self, w: &mut dyn Write) -> io::Result<()> {
        for (idx, g) in self.proof_order.iter().enumerate() {
            writeln!(
                w,
                "{}: {:?} cycle={} {}",
                idx + 1,
                g.members,
                g.cycle,
                g.reason
            )?;
        }
        writeln!(
            w,
            "Process candidates by ascending measured cost: {:?}. No switch authorized.",
            self.switch_order
        )?;
        for key in &self.switch_order {
            writeln!(w, "  {key}: {} ns/s", self.switch_cost_ns_per_second[key])?;
        }
        for (k, why) in &self.switch_refusals {
            writeln!(w, "  {k}: {why}")?;
        }
        if let Some(c) = &self.invalidation {
            writeln!(
                w,
                "Invalidate {}: {} {:?}",
                c.scope, c.reason, c.invalidated
            )?;
        }
        Ok(())
    }
}
