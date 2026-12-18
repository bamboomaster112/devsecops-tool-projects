const test = require("node:test");
const assert = require("node:assert");
const { buildMessage } = require("../src/notify");

test("lists items by name and adds up the total", () => {
  const msg = buildMessage({ id: 7, items: [{ name: "tea", qty: 2, price: 3 }, { name: "cake", qty: 1, price: 4.5 }] });
  assert.strictEqual(msg.text, "Order 7: 1 x cake, 2 x tea");
  assert.strictEqual(msg.total, 10.5);
});
