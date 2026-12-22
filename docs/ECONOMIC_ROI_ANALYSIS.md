# Three-year deployment cost

The comparison asks how much budget a small school would need to evaluate a local alternative. The prototype lacks managed incident response, attachment sandboxing, reputation feeds and a service commitment. The cash difference only applies if a separate purchase could actually be avoided. No avoided fraud, downtime or security incident enters the calculation.

## Price evidence recorded 22 December 2026

- [Microsoft Ireland, Defender for Office 365](https://www.microsoft.com/en-ie/security/business/siem-and-xdr/microsoft-defender-office-365?market=ie). Plan 1 lists €1.73 per user per month on annual billing, excluding VAT. Plan 2 lists €4.30. These are public Irish reference prices. Moldovan school eligibility, an existing Microsoft bundle or a negotiated discount could change the incremental price.
- [ANRE regulated supply table](https://anre.md/energie-electrica-3-290) and [25 November 2026 supply decisions](https://anre.md/index.php/anre-a-aprobat-ajustarea-preturilor-reglementate-pentru-furnizarea-energiei-electrice-3-1454). Low-voltage universal service is 4.58 MDL/kWh for Premier Energy and 4.99 for FEE Nord, excluding VAT. Check the connection and contract on the school's actual bill. The model uses the first tariff.

## Assumptions and arithmetic

One device costs an assumed €280. Setup and orientation cost an assumed €120. Continuous average draw of 15 W gives 0.015 × 8,760 = 131.4 kWh/year. At 4.58 MDL/kWh that is 601.812 MDL/year. A planning rate of 20 MDL per euro gives €30.09/year after rounding. Neither the exchange rate nor the power draw was measured. At the northern tariff the same load would cost €32.78/year. Taxes, renewal, review labor, model development and ongoing maintenance are excluded.

| Seats | Plan 1 over 36 months | Local cost | Difference | Reduction | Simple payback |
|---:|---:|---:|---:|---:|---:|
| 40 | €2,491.20 | €490.27 | €2,000.93 | 80.3% | 6.0 months |
| 100 | €6,228.00 | €490.27 | €5,737.73 | 92.1% | 2.3 months |
| 250 | €15,570.00 | €490.27 | €15,079.73 | 96.9% | 0.9 months |

For 40 seats the comparator costs 40 × 36 × €1.73. Local cost is €400 + 3 × €30.09 or €0.34 per seat-month. The reduction divides the difference by the comparator. The dashboard's simple ROI divides it by local cost (408.1%). Payback divides €400 by €69.20 minus €30.09/12 per month. In this scenario, extra review and maintenance above €55.58 a month would erase the difference. At €20/hour this is about 2.8 staff hours monthly. If the commercial service is already included at zero incremental cost, buying this hardware adds cost.

The 100- and 250-seat rows assume the same device can handle the load. Queue throughput, peak demand and energy under continuous SLM traffic remain unmeasured. No school deployment or realized savings are claimed.
