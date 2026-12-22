# Sprint review and stand guide

Print [POSTER_A0.pdf](POSTER_A0.pdf) at 100% on one vertical A0 sheet, 841 × 1189 mm. Bring the separate abstract, visual annex, paper, plan and updated dated logbook. Use the fictional dataset for the demonstration. Do not display personal mail, commercial logos, trophies or exposed wiring.

## Three-minute presentation in English

**First minute.** A school office receives a message asking for a payment change. The wording seems normal. How much can a local filter tell us without sending that message to another service? PhishGuard Local lets a reviewer inspect the sender, the reply address and the structure of a link. The research question was whether a small fine-tuned model could beat a simpler text classifier.

**Second minute.** Choose a sample in the scanner and point to an evidence card. Show how a review changes the local record. Explain that this is fictional development mail. In the original experiment, words from the examples had found their way into the rules. The new evaluation uses two public archives and keeps the original 180 examples for development. Both classes receive the same authentication results.

**Final minute.** The simpler classifier caught 146 of 150 phishing messages. The adapted model plus entropy caught 63. Entropy helped the adapted model find 13 more attacks, at the price of seven more false alarms. The hypothesis failed. The age and source of the archives also differ. A better follow-up would use independently labeled local emails from the same period and measure how much work the warnings create. The AI disclosure identifies the tools used for implementation and analysis.

## Prezentare în română

**Primul minut.** Secretariatul primește un mesaj prin care i se cere să schimbe datele unei plăți. Textul pare obișnuit. Cum poate fi verificat mesajul fără a-l trimite unui serviciu extern? PhishGuard Local afișează adresa expeditorului, adresa de răspuns și semnalele din linkuri. Întrebarea cercetării a fost dacă un model lingvistic mic, adaptat local, poate depăși un clasificator de text mai simplu.

**Al doilea minut.** Alege un exemplu fictiv și arată cum se verifică o alertă. Explică diferența dintre înregistrarea locală și mesajul real din căsuța poștală. În prima versiune, unele reguli reproduceau expresii din exemplele de test. În versiunea actuală, cele 180 de exemple sintetice sunt rezervate dezvoltării. Pentru evaluare au fost selectate mesaje din două arhive publice. Rezultatele SPF și DMARC au fost uniformizate.

**Ultimul minut.** TF-IDF a identificat 146 dintre cele 150 de mesaje frauduloase. Modelul adaptat, împreună cu regula bazată pe entropie, a identificat 63. Entropia a permis detectarea a încă 13 tentative, dar a produs șapte alarme false suplimentare. Ipoteza nu s-a confirmat. Arhivele provin din perioade diferite. Următorul experiment ar trebui să folosească mesaje locale evaluate independent și să măsoare timpul necesar verificării alertelor. Precizează ce instrumente de inteligență artificială au fost folosite și ce ai verificat personal.

## Fifteen-minute technical review

- Minutes 0–3. Demonstrate a scan and review. Explain what gets stored and why a no-alert result is uncertain.
- Minutes 3–6. Open benchmarks/prepare.py and backend/slm.py. Show why IDs and authentication outcomes cannot reveal archive labels to the classifiers.
- Minutes 6–9. Trace one conversation through encode and padded in backend/train_qlora.py. Show the ignored prefix, ignored padding and supervised answer. Distinguish the NF4 training base from Q4_K_M inference.
- Minutes 9–12. Run `python3 -m benchmarks.verify`. Recompute combined F1 as 126 divided by 231. Explain why a 24-message translation check is still 24 sources.
- Minutes 12–15. Discuss false alarms, the price assumptions, archive bias, AI assistance and the next native-language evaluation. Show dated verification evidence only for work actually completed.
