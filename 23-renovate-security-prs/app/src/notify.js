// Builds an order notification and posts it to a webhook.
const _ = require("lodash");
const fetch = require("node-fetch");

function buildMessage(order) {
  const items = _.sortBy(order.items, "name").map((i) => `${i.qty} x ${i.name}`);
  return { text: `Order ${order.id}: ${items.join(", ")}`, total: _.sumBy(order.items, (i) => i.qty * i.price) };
}

async function send(url, order) {
  const res = await fetch(url, { method: "POST", body: JSON.stringify(buildMessage(order)), headers: { "content-type": "application/json" } });
  return res.status;
}

module.exports = { buildMessage, send };
