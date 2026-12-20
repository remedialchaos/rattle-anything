export function isLeap(year) {
  if (typeof year !== 'bigint') {
    throw new TypeError('expected exact BigInt year');
  }
  return year % 4n === 0n && (year % 100n !== 0n || year % 400n === 0n);
}
