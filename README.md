# Ghostdesk

**A restaurant and fast-food system that runs on our servers.** Till, recipe costing, stock, purchases, waste, expenses and profit & loss in one place, for owners, managers and cashiers. Built and hosted by [Midnight Ghost Studio](https://midnightghost.shop).

- Live demo, no sign-up: **https://panel.midnightghost.shop/?demo** (switch between owner, manager, cashier and the studio's Platform view)
- Languages: English (default) · Français · ქართული

<table><tr><td width="50%"><img src="assets/dashboard.jpg" alt="Dashboard" width="100%"><br><sub>Dashboard</sub></td><td width="50%"><img src="assets/kitchen.jpg" alt="Kitchen display" width="100%"><br><sub>Kitchen display</sub></td></tr>
<tr><td width="50%"><img src="assets/delivery.jpg" alt="Delivery board" width="100%"><br><sub>Delivery</sub></td><td width="50%"><img src="assets/platform.jpg" alt="Platform panel" width="100%"><br><sub>Platform (studio)</sub></td></tr></table>

## What it gives a business

| | |
|---|---|
| **Real food cost** | Every recipe is costed to the gram, waste included. Margin per dish and a suggested price for your target food-cost %. |
| **Stock that counts itself** | Each sale deducts its ingredients. Purchases update the weighted-average cost; low items are flagged before you run out. |
| **Keeps selling offline** | If the internet drops, the till keeps working. Sales wait on the device and sync when the connection is back, never twice. |
| **Live on every screen** | Owner, manager and cashier see the same numbers within seconds, on phone, tablet or laptop. |
| **No passwords to leak** | Everyone signs in with a one-time code sent by email. Each role sees only what it needs: cashiers never see profit. |
| **Kitchen display** | Tickets arrive from the till in seconds with order type, table and notes; the kitchen moves them New → Preparing → Ready → Served, with a sound for new tickets. |
| **Refunds with a trail** | Owners and managers refund with a reason; the sale stays in history marked as refunded, leaves the reports, and its ingredients go back to stock. Every refund, price change, team change and settings change lands in the activity log. |
| **Delivery / Livraison** | Phone, website and platform orders (Uber Eats, Deliveroo, Wolt, Glovo, Bolt Food). Customer address book with lookup by phone, zones with fee, minimum order and ETA, cash on delivery, a dispatch board (ready → on the way → delivered) with couriers, map and call links, and platform commissions in profit & loss. |
| **Any POS terminal or tablet** | Runs on Android POS terminals (Sunmi, PAX, iMin and similar), Android tablets, iPads and handhelds, portrait or landscape. On landscape screens the till fits the screen, with big touch buttons and a compact icon menu. Installs as an app from Chrome, runs full screen and keeps the screen on. USB or Bluetooth barcode scanners add items to the cart, and receipts print on 80 or 58 mm thermal printers (or A4). Older devices get a light mode. |
| **End of day in one click** | Z-report with orders, VAT, card and cash, dine-in / takeaway / delivery, discounts and refunds. |
| **P&L without spreadsheets** | Revenue, VAT, cost of goods, expenses and net profit by day, week or month, plus menu engineering and a weekday × hour heatmap. |

## Platform (super admin)

Midnight Ghost Studio runs every restaurant from one panel: reports, tasks, all accounts, roles & access, clients (plan, status, export), support tickets, announcements shown inside every restaurant, moderation flags (new sign-ups, high refunds, idle, overdue), finance, billing, activity log, integrations and system health. Super admins are listed only in the server's `SUPERADMINS` secret; a suspended restaurant is locked out, super admins never are.

**All accounts.** Create an account for any person in any restaurant (or open a new restaurant with its owner in the same step), pick the role (owner, manager or cashier), and optionally send a welcome email in English, French or Georgian. Rename, change role, move to another restaurant, turn off, sign out everywhere or delete. The last active owner of a restaurant with staff or sales cannot be removed, and studio admin accounts are protected. Every change goes to the activity log.

| Endpoint | What it does |
|---|---|
| `POST /admin/user` | Create an account in an existing restaurant (`org`) or a new one (`newOrg`), optional `invite` email |
| `PATCH /admin/user/:id` | Rename, change role, move restaurant, activate / deactivate, sign out |
| `DELETE /admin/user/:id` | Delete an account (sessions too); sales and records stay with the restaurant |

## Integrations

- **Webhooks** per restaurant: Slack and Discord get a readable message, any other https URL gets JSON signed with HMAC-SHA256 (`X-Ghostdesk-Signature`). Events: new order, refund, low stock, support reply.
- **Daily email summary** at 07:00 Paris (Cloudflare cron): owners who opt in get yesterday's revenue, orders, food cost, refunds and low stock; super admins get a platform report.
- **Uptime check**: `GET /health`, for UptimeRobot, Better Stack or similar.
- **Error reports**: the app sends uncaught errors to `/client-error`; they appear in Cloudflare Workers logs (observability on).
- Ready to connect: Stripe (plan payments), Telegram (alerts).

## Server

This repository is the API behind the app: a **Cloudflare Worker** with a **D1** (SQLite) database in Western Europe.

- Every stored record is rebuilt field by field on the server (and again in the app), so malformed or hostile data never reaches another user's screen. The app runs under a strict Content-Security-Policy (no inline scripts).
- Security headers on every API response (HSTS, CSP, no framing); JSON-only writes; cashier discounts capped at 15%; "sign out on all devices".
- Sign-in: 6-digit email code (10 min, single use, 5 tries), sent with Resend; 30-day bearer sessions stored hashed; per-IP and per-email rate limits.
- Roles: owner (everything), manager (no expenses, team or settings), cashier (till only, last 36 h of orders).
- Stock, cost and order prices are computed on the server, so a till cannot change a price.
- Offline sales carry a client id; the server stores each one once.
- Clients pick up changes from `/changes?since=` every 8 s.
- The app itself (single HTML file + service worker) lives in [midnight-ghost/console](https://github.com/midnightghostrides/midnight-ghost/tree/main/console).

### Run it

```
npx wrangler d1 execute ghostdesk --remote --file=schema.sql
npx wrangler secret put RESEND_KEY
npx wrangler deploy
```

© Midnight Ghost Studio. All rights reserved.
