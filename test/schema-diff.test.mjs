import test from "node:test";
import assert from "node:assert/strict";
import { diffWebhookSchemas } from "../src/schema-diff.mjs";

test("detects non-breaking webhook payload additions", () => {
  const v1 = {
    type: "object",
    required: ["event", "id"],
    properties: {
      event: { enum: ["invoice.paid"] },
      id: { type: "string" },
    },
  };
  const v2 = {
    type: "object",
    required: ["event", "id"],
    properties: {
      event: { enum: ["invoice.paid", "invoice.failed"] },
      id: { type: "string" },
      metadata: { type: "object" },
    },
  };
  const res = diffWebhookSchemas(v1, v2);
  assert.equal(res.compatible, true);
  assert.equal(res.breaking.length, 0);
  assert.equal(res.nonBreaking.length, 2);
});

test("detects breaking webhook payload changes", () => {
  const v1 = {
    type: "object",
    required: ["event"],
    properties: {
      event: { type: "string" },
      amount: { type: ["integer", "string"] },
      legacy_id: { type: "string" },
    },
  };
  const v2 = {
    type: "object",
    required: ["event", "amount"],
    properties: {
      event: { type: "string" },
      amount: { type: "integer" },
    },
  };
  const res = diffWebhookSchemas(v1, v2);
  assert.equal(res.compatible, false);
  const kinds = res.breaking.map((b) => b.kind);
  assert.ok(kinds.includes("required_added"));
  assert.ok(kinds.includes("type_narrowed"));
  assert.ok(kinds.includes("property_removed"));
});
