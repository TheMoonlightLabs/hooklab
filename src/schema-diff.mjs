export function diffWebhookSchemas(oldSchema, newSchema, path = "$") {
  const breaking = [];
  const nonBreaking = [];

  if (!oldSchema || !newSchema || typeof oldSchema !== "object" || typeof newSchema !== "object") {
    return { compatible: true, breaking, nonBreaking };
  }

  const oldTypes = Array.isArray(oldSchema.type) ? oldSchema.type : oldSchema.type ? [oldSchema.type] : [];
  const newTypes = Array.isArray(newSchema.type) ? newSchema.type : newSchema.type ? [newSchema.type] : [];
  if (oldTypes.length > 0 && newTypes.length > 0) {
    const removedTypes = oldTypes.filter((t) => !newTypes.includes(t));
    if (removedTypes.length > 0) {
      breaking.push({ path, kind: "type_narrowed", message: `Removed allowed type(s): ${removedTypes.join(", ")}` });
    }
    const addedTypes = newTypes.filter((t) => !oldTypes.includes(t));
    if (addedTypes.length > 0) {
      nonBreaking.push({ path, kind: "type_widened", message: `Added allowed type(s): ${addedTypes.join(", ")}` });
    }
  }

  if (Array.isArray(oldSchema.enum) && Array.isArray(newSchema.enum)) {
    const removed = oldSchema.enum.filter((v) => !newSchema.enum.includes(v));
    if (removed.length > 0) {
      breaking.push({ path, kind: "enum_removed", message: `Removed enum value(s): ${JSON.stringify(removed)}` });
    }
    const added = newSchema.enum.filter((v) => !oldSchema.enum.includes(v));
    if (added.length > 0) {
      nonBreaking.push({ path, kind: "enum_added", message: `Added enum value(s): ${JSON.stringify(added)}` });
    }
  }

  const oldReq = new Set(Array.isArray(oldSchema.required) ? oldSchema.required : []);
  const newReq = new Set(Array.isArray(newSchema.required) ? newSchema.required : []);
  for (const r of newReq) {
    if (!oldReq.has(r)) {
      breaking.push({ path: `${path}.${r}`, kind: "required_added", message: `Property '${r}' became required` });
    }
  }
  for (const r of oldReq) {
    if (!newReq.has(r)) {
      nonBreaking.push({ path: `${path}.${r}`, kind: "required_removed", message: `Property '${r}' is no longer required` });
    }
  }

  const oldProps = oldSchema.properties || {};
  const newProps = newSchema.properties || {};
  for (const [k, oldProp] of Object.entries(oldProps)) {
    if (!Object.hasOwn(newProps, k)) {
      breaking.push({ path: `${path}.${k}`, kind: "property_removed", message: `Property '${k}' was removed` });
    } else {
      const sub = diffWebhookSchemas(oldProp, newProps[k], `${path}.${k}`);
      breaking.push(...sub.breaking);
      nonBreaking.push(...sub.nonBreaking);
    }
  }
  for (const k of Object.keys(newProps)) {
    if (!Object.hasOwn(oldProps, k)) {
      nonBreaking.push({ path: `${path}.${k}`, kind: "property_added", message: `New property '${k}' added` });
    }
  }

  if (oldSchema.items && newSchema.items) {
    const sub = diffWebhookSchemas(oldSchema.items, newSchema.items, `${path}[]`);
    breaking.push(...sub.breaking);
    nonBreaking.push(...sub.nonBreaking);
  }

  return { compatible: breaking.length === 0, breaking, nonBreaking };
}
