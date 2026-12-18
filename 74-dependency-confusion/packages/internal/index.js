module.exports = { total: (lines) => lines.reduce((s, l) => s + l.qty * l.price, 0), origin: "internal registry" };
