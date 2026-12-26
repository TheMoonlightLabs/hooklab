/**
 * HookLab Payload Diff — Structural & breaking-change diff for JSON webhook payloads.
 */

function valueType(val) {
  if (val === null) return 'null';
  if (Array.isArray(val)) return 'array';
  return typeof val;
}

function diffRecursive(before, after, path, changes, maxDepth = 16) {
  if (maxDepth <= 0) {
    if (JSON.stringify(before) !== JSON.stringify(after)) {
      changes.push({
        path: path || '$',
        kind: 'value_changed',
        breaking: false,
        before,
        after,
      });
    }
    return;
  }

  const tBefore = valueType(before);
  const tAfter = valueType(after);

  if (tBefore !== tAfter) {
    changes.push({
      path: path || '$',
      kind: 'type_changed',
      breaking: true,
      beforeType: tBefore,
      afterType: tAfter,
      before,
      after,
    });
    return;
  }

  if (tBefore === 'object') {
    const keysBefore = new Set(Object.keys(before));
    const keysAfter = new Set(Object.keys(after));
    const allKeys = [...new Set([...keysBefore, ...keysAfter])].sort();

    for (const key of allKeys) {
      const childPath = path ? `${path}.${key}` : key;
      if (!keysAfter.has(key)) {
        changes.push({
          path: childPath,
          kind: 'removed',
          breaking: true,
          beforeType: valueType(before[key]),
          before: before[key],
        });
      } else if (!keysBefore.has(key)) {
        changes.push({
          path: childPath,
          kind: 'added',
          breaking: false,
          afterType: valueType(after[key]),
          after: after[key],
        });
      } else {
        diffRecursive(before[key], after[key], childPath, changes, maxDepth - 1);
      }
    }
    return;
  }

  if (tBefore === 'array') {
    const minLen = Math.min(before.length, after.length);
    for (let i = 0; i < minLen; i++) {
      diffRecursive(before[i], after[i], `${path || '$'}[${i}]`, changes, maxDepth - 1);
    }
    if (after.length < before.length) {
      for (let i = after.length; i < before.length; i++) {
        changes.push({
          path: `${path || '$'}[${i}]`,
          kind: 'removed',
          breaking: true,
          before: before[i],
        });
      }
    } else if (after.length > before.length) {
      for (let i = before.length; i < after.length; i++) {
        changes.push({
          path: `${path || '$'}[${i}]`,
          kind: 'added',
          breaking: false,
          after: after[i],
        });
      }
    }
    return;
  }

  if (before !== after) {
    changes.push({
      path: path || '$',
      kind: 'value_changed',
      breaking: false,
      before,
      after,
    });
  }
}

export function diffPayloads(beforePayload, afterPayload) {
  let beforeObj = beforePayload;
  let afterObj = afterPayload;

  if (typeof beforePayload === 'string') {
    try {
      beforeObj = JSON.parse(beforePayload);
    } catch (err) {
      throw Object.assign(new Error(`Invalid JSON in "before" payload: ${err.message}`), {
        code: 'INVALID_JSON',
      });
    }
  }
  if (typeof afterPayload === 'string') {
    try {
      afterObj = JSON.parse(afterPayload);
    } catch (err) {
      throw Object.assign(new Error(`Invalid JSON in "after" payload: ${err.message}`), {
        code: 'INVALID_JSON',
      });
    }
  }

  const changes = [];
  diffRecursive(beforeObj, afterObj, '', changes);

  const breakingCount = changes.filter((c) => c.breaking).length;
  const nonBreakingCount = changes.length - breakingCount;

  return {
    compatible: breakingCount === 0,
    totalChanges: changes.length,
    breakingCount,
    nonBreakingCount,
    changes,
  };
}
