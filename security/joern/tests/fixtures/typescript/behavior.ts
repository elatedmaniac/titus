export function check(resource: string): boolean { return resource === "public"; }
export function emit(resource: string): string { return resource; }
export function unchanged(resource: string): string {
  if (!check(resource)) return "denied";
  return emit(resource);
}
export function reassigned(resource: string): string {
  let selected = resource;
  if (!check(selected)) return "denied";
  selected = "secret";
  return emit(selected);
}
export function alias(resource: string): string {
  const selected = resource;
  if (!check(resource)) return "denied";
  return emit(selected);
}
export function ignored(resource: string): string {
  check(resource);
  return emit(resource);
}
