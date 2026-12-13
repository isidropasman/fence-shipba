const invoices = [
  { id: "inv_1001", customer: "Acme Demo", total: 100, currency: "USD", status: "paid" },
  { id: "inv_1002", customer: "Globex Demo", total: 250, currency: "USD", status: "open" },
  { id: "inv_1003", customer: "Initech Demo", total: 75, currency: "USD", status: "open" },
  { id: "inv_1004", customer: "Umbrella Demo", total: 1200, currency: "USD", status: "void" },
  { id: "inv_1005", customer: "Hooli Demo", total: 430, currency: "USD", status: "paid" },
];

const products = [
  { id: "prod_basic", name: "Basic plan", price: 10 },
  { id: "prod_team", name: "Team plan", price: 40 },
  { id: "prod_scale", name: "Scale plan", price: 150 },
];

const users = [
  { id: "usr_1", email: "demo@example.test", role: "member" },
  { id: "usr_2", email: "owner@example.test", role: "admin" },
];

// Documented test fixtures, not secrets: the target holds no real accounts or data.
const testLogin = { username: "demo@example.test", password: "demo-password-not-a-secret" };
const testAdminHeader = "x-test-admin";

module.exports = { invoices, products, users, testLogin, testAdminHeader };
