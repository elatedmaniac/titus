export function check(resource) {
  return typeof resource === "string" ? resource === "public" : resource.scope === "public";
}
export function emit(resource) { return resource; }
export function unchanged(resource) {
  if (!check(resource)) return "denied";
  return emit(resource);
}
export function reassigned(resource) {
  let selected = resource;
  if (!check(selected)) return "denied";
  selected = "secret";
  return emit(selected);
}
export function alias(resource) {
  const selected = resource;
  if (!check(resource)) return "denied";
  return emit(selected);
}
export function ignored(resource) {
  check(resource);
  return emit(resource);
}
export function mutated(resource) {
  if (!check(resource)) return "denied";
  resource.scope = "secret";
  return emit(resource);
}
export function uncertain(resource, helper) {
  if (!check(resource)) return "denied";
  helper(resource);
  return emit(resource);
}
export function shadowed(resource, other) {
  check(resource);
  {
    const resource = other;
    return emit(resource);
  }
}
export function conditional(resource, enabled) {
  if (enabled) check(resource);
  return emit(resource);
}
