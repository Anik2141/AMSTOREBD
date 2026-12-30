# AMSTOREBD — deployment package

## Fast deploy (preview only)
1. Create a GitHub repository named `amstorebd` (Private is recommended).
2. Upload the contents of this folder to the repository root (not the ZIP file itself).
3. In Render choose New → Blueprint, connect the GitHub repository, and apply `render.yaml`.
4. Set `ADMIN_PASSWORD` to a strong unique password in Render. Never put it in GitHub.
5. After deployment, Render shows the public `https://amstorebd.onrender.com`-style URL in the service dashboard; the exact URL is only known after successful deployment.

**Important:** This app currently stores orders in a local SQLite file and uses the default in-memory Express session store. Render Free has an ephemeral filesystem, so order data can disappear on restarts/spin-down/redeploy. Use this only as a preview; do not accept real customer orders until persistent PostgreSQL storage and a production session store are configured and tested. Free Render services also sleep after inactivity.

# AM STORE — deployable full-stack starter

AM STORE includes a responsive storefront, product categories, cart, Cash on Delivery checkout, admin login, product management, order status management, SQLite persistence and an admin-only CSV export for manual ShopBase BD order submission.

## Run locally (Windows)

1. Install Node.js 20 or newer.
2. Extract this ZIP.
3. Open the `AM_STORE_FULL` folder in Terminal / PowerShell.
4. Copy `.env.example` to `.env`.
5. Set a long random `SESSION_SECRET`, a unique `ADMIN_USER`, and a strong `ADMIN_PASSWORD` in `.env`.
6. Run:

   ```bash
   npm install
   npm start
   ```

7. Open the storefront at `http://localhost:3000` and admin at `http://localhost:3000/admin.html`.

## Admin workflow

- Sign in using the credentials configured in `.env`.
- Add verified products and selling prices.
- Review customer orders in the dashboard.
- Click **Export supplier CSV** to download orders that are new or supplier-pending.
- Check stock, wholesale price and delivery conditions in ShopBase BD, submit each order through the supplier's approved workflow, then update its status in AM STORE.

## ShopBase BD integration

The project has a safe manual handoff workflow, not a live API integration. Publicly available ShopBase BD information did not provide API documentation or credentials, so no API endpoint has been guessed. Read `SHOPBASE_BD_INTEGRATION.md` for the exact access details to request from ShopBase BD. Once they provide official API docs and credentials, the supplier adapter can be implemented and tested.

## Before going live

- This ZIP is source code, not a hosted website. You still need a domain and a Node.js-capable hosting provider.
- Use HTTPS and a persistent session store suitable for production; Express's default in-memory session store is for development only.
- Configure persistent disk/database storage and automated backups. SQLite must be stored on a persistent volume.
- Replace all sample products, icons, prices and descriptions with supplier-approved listings, images, confirmed costs and resale permission.
- Confirm delivery fees, return/refund policy, privacy notice and customer support contact details.
- Online payment is intentionally disabled. Integrate a Bangladesh-supported payment gateway only with a merchant account, server-side payment initiation, signed callback/webhook verification, reconciliation and refund handling.
- No automatic SMS/email, courier integration, tax calculation or supplier API ordering is enabled.
- Never commit `.env`, database files, passwords, OTPs, payment PINs or supplier API keys to GitHub.
- Account, payment and supplier onboarding may require an adult account holder/guardian. Follow provider age and identity rules.

## Health check

After starting the server, visit `http://localhost:3000/api/health`.

## Hosting note

Deploy this Node app to a backend-capable host (not GitHub Pages). Configure environment variables in the host dashboard and attach persistent storage for the SQLite database. Test checkout, admin login, CSV export and backups before publishing the domain.


## Google AdSense (not active until approved)
- Ad placeholders are included on the storefront. No ads will load until you add the real publisher ID and ad-unit IDs in `public/ads-config.js`.
- Apply at Google AdSense, add your live site, paste the exact verification code/requirements Google provides, and wait for approval. Ads cannot earn money before approval.
- After approval, add the exact seller line from your AdSense account to `public/ads.txt`. Never guess a publisher ID.
- Replace all policy-page placeholders with your real business name and working contact details. Replace sample product listings with original, accurate, supplier-approved product information and images.
