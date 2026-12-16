# CPF HSE Dashboard – Analytics Enhancement

## What changed
- Added an Advanced HSE Data Analysis section to the Dashboard.
- Added a weighted risk index for unsafe findings (High=5, Medium=3, Low=1); Positive Observations are excluded.
- Added open-action ageing bands (0–7, 8–14, 15–30, over 30 calendar days).
- Added latest-month versus previous-month observation trend when at least two dated months exist.
- Added data-quality indicators for missing date, action owner, target date, and department.
- Added management priority signals for overdue actions, open high-severity findings, repeated locations, and missing ownership/deadline fields.
- Added responsive styling for desktop and mobile.
- Updated the service-worker cache version to ensure clients fetch the new dashboard assets.

## Data integrity and interpretation
- All analysis is calculated from the existing records loaded by the application; no sample data or fabricated KPIs were introduced.
- Risk index is a descriptive weighted indicator, not a formal risk assessment or replacement for the site's approved risk matrix.
- Ageing uses calendar days from observation date to the current date.
- Month-on-month comparison is shown only when two months of dated observations are available.
- Missing-field completeness is based on four fields: date, action owner, target date, and department.
- Existing API routes, D1 schema, authentication, user roles, imports, exports, and record structures were not intentionally changed.

## Validation
- Inline application JavaScript passed `node --check`.
