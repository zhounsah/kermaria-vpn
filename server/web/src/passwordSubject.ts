export function isLocalPasswordSubject(value: string): boolean {
  return /^local:[0-9a-f]{32}$/.test(value) && !/^local:0{32}$/.test(value);
}
