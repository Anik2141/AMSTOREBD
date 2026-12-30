# ShopBase BD integration status

## What is connected in this build

- AM STORE saves customer COD orders in its own SQLite database.
- Admin can export new / supplier-pending orders to a UTF-8 CSV file.
- Admin can open the official ShopBase BD website from the dashboard.
- Admin must verify the product, wholesale price, stock, shipping fee and delivery terms in ShopBase BD, submit the order there, then update the AM STORE order status.

## What is NOT connected yet

There is no live ShopBase BD API call in this project. The public ShopBase BD pages reviewed for this build describe its reseller/dropshipping workflow, but no public developer API documentation, API base URL, authentication method, product endpoint, order endpoint or webhook specification was available. Do not paste guessed endpoints or credentials into the website.

ShopBase BD's public site says its reseller service handles product collection, packing and courier booking, and its terms describe profit payout after delivery. Confirm the current workflow and fees directly with ShopBase BD before taking customer orders.

## Request these details from ShopBase BD

Contact the official support team and ask whether they provide a partner/reseller API for an independent website. If yes, request:

1. API documentation and base URL.
2. Authentication method and a test/sandbox account.
3. Product list, product detail, price and stock endpoints.
4. Order creation endpoint and required fields.
5. Order status / tracking endpoint or webhook events.
6. Rules for COD, delivery charges, cancellations, returns and reseller profit settlement.
7. Permission to use product photos, descriptions and videos on AM STORE.

Official contact details listed on ShopBase BD's website: support@shopbasebd.com and 09647300100. Website: https://shopbasebd.com/.

## Safe activation sequence

1. Get written API access and documentation from ShopBase BD.
2. Test product sync and order submission using their sandbox/test account.
3. Verify duplicate-order prevention, stock/price changes, cancellations and delivery status updates.
4. Keep all API keys in server environment variables, never in browser JavaScript or GitHub.
5. Enable production sync only after ShopBase BD confirms the integration and test orders reconcile correctly.
