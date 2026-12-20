"""Local handshake-based MCP over stdio. No subprocess, build, or path tools."""
import json
import sys


from demo import INTERFACES

MCP = INTERFACES['mcp']
VERSIONS = MCP['protocols']


def tools(args):
    descriptions = {
        'rattle_task': 'Read reviewed editable texts and any operator-selected proof goals, without recordings.',
        'rattle_review': 'Inspect the staged proposal and digest. Cannot approve it.',
    }
    if args.private:
        descriptions['rattle_report'] = 'Read a compact operator rerun result. Never executes the candidate.'
    if args.allow_propose:
        descriptions['rattle_propose'] = 'Stage one proposal for review. Does not edit the source or run a build.'
    for name, description in descriptions.items():
        write = name == 'rattle_propose'
        fields = {'run': dict(type='string', enum=[args.run])}
        if write:
            fields.update(base=dict(type='string'), files=dict(type='object', additionalProperties=dict(type='string')))
        yield dict(name=name, description=description,
                   annotations=dict(readOnlyHint=not write, destructiveHint=False, openWorldHint=False),
                   inputSchema=dict(type='object', properties=fields, required=list(fields), additionalProperties=False))


def call(args, api, name, data):
    if name == 'rattle_report':
        return api.receipt(args)
    with api.migration.workspace(args) as home:
        if name == 'rattle_task':
            return api.task(args, home)[0]
        if name == 'rattle_review':
            return api.pending(args, home)[0]
        if name == 'rattle_propose' and args.allow_propose:
            return api.submit(args, home, data)
    raise ValueError('unsupported operation')


def serve(args, api):
    available = {t['name']: t for t in tools(args)}
    phase = 'new'

    def reply(**body):
        print(json.dumps(dict(jsonrpc='2.0', id=request_id, **body)), flush=True)

    def error(code, message):
        reply(error=dict(code=code, message=message))

    while line := sys.stdin.buffer.readline(api.LIMIT + 1):
        request_id = None
        if len(line) > api.LIMIT:
            error(-32600, 'frame exceeds 64 KiB')
            return 1
        try:
            msg = api.strict(line)
        except api.ERRORS:
            error(-32700, 'invalid JSON')
            continue
        if not isinstance(msg, dict) or msg.get('jsonrpc') != '2.0' or not isinstance(msg.get('method'), str):
            error(-32600, 'invalid request')
            continue
        method = msg['method']
        if 'id' not in msg:
            if method == 'notifications/initialized' and phase == 'initializing':
                phase = 'ready'
            continue  # Notifications never invoke tools.
        if type(msg['id']) not in (str, int):
            error(-32600, 'invalid id')
            continue
        request_id = msg['id']
        params = msg.get('params', {})
        if not isinstance(params, dict):
            error(-32602, 'invalid parameters')
        elif method == 'ping':
            reply(result={})
        elif method == 'initialize' and phase == 'new':
            version = params.get('protocolVersion')
            phase = 'initializing'
            reply(result=dict(protocolVersion=version if version in VERSIONS else VERSIONS[0],
                              capabilities=dict(tools={}, experimental={'rattle-anything': {'schema': MCP['schema']}}),
                              serverInfo=dict(name='rattle-anything', version=INTERFACES['release'])))
        elif method not in ('tools/list', 'tools/call'):
            error(-32601, 'method not found')
        elif phase != 'ready':
            error(-32600, 'initialize first')
        elif method == 'tools/list':
            reply(result=dict(tools=list(available.values())))
        else:
            name = params.get('name')
            data = params.get('arguments')
            if not isinstance(name, str) or name not in available:
                error(-32602, 'unknown or disabled tool')
                continue
            if (not isinstance(data, dict) or data.get('run') != args.run or
                    set(data) != set(available[name]['inputSchema']['required'])):
                error(-32602, 'wrong run or arguments')
                continue
            try:
                value = call(args, api, name, data)
                reply(result=dict(content=[dict(type='text', text=json.dumps(value, sort_keys=True))], isError=False))
            except api.ERRORS:
                reply(result=dict(content=[dict(type='text', text='Request refused. Check the local task, '
                                                'proposal scope and evidence.')], isError=True))
    return 0
