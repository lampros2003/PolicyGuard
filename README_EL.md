# PolicyGuard

*In English: [README.md](README.md).*

Πύλη εκτέλεσης που επιβάλλει τη γραπτή πολιτική σε κάθε κλήση εργαλείου ενός πράκτορα ΤΝ.
Έχει: compiler πολιτικής σε κανόνες, πύλη με OPA, γενική κλάση `Guard` για οποιονδήποτε πράκτορα και πεδίο, εφαρμογή web
για ανθρώπινη αναθεώρηση, ενεργοποίηση και ουρά παραπομπών, κώδικα αξιολόγησης, αποτελέσματα και 1.098 αυτόματα τεστ.
Τα δεδομένα των benchmarks για τα τεστ των προσαρμογέων τα φέρνει το `scripts.install_benchmarks`.

## Φάκελοι

- `backend/policyguard/`: ο πυρήνας (γλώσσα κανόνων, compiler, πύλη, OPA, web)· `backend/tests/`: τα τεστ
- `policies/`: πολιτικές και σχέδια κανόνων ανά πεδίο · `evaluation/`: ανεξάρτητη μέτρηση · `scripts/`: επιδείξεις και βοηθητικά τεστ
- `examples/dot-refunds/`: το `policyguard init` μία φορά σε πραγματικό κανονισμό, τον κανόνα επιστροφών χρημάτων του Υπουργείου Μεταφορών των ΗΠΑ για τις αεροπορικές εταιρείες (14 CFR Part 260, αυτούσια αποσπάσματα από το eCFR)· η πύλη του αποφασίζει 25 από τις 49 κλήσεις που επισημάνθηκαν από τον κανονισμό πριν από τη μεταγλώττιση όπως ορίζει ο κανονισμός (`python examples/dot-refunds/run.py`, που εξηγεί καθεμία από τις άλλες 24)
- `examples/gdpr-requests/`: το `policyguard init` πάνω στο ίδιο το κείμενο του ΓΚΠΔ (άρθρα 12, 15, 17, 18 και 21, όπως στην Επίσημη Εφημερίδα) για βοηθό αιτημάτων προστασίας δεδομένων με 13 εργαλεία· η πύλη που έγραψε αποφασίζει 30 από τις 44 κλήσεις, επισημασμένες εκ των προτέρων με βάση τον Κανονισμό, όπως ορίζει ο Κανονισμός (`python examples/gdpr-requests/run.py`)
- `docs/`: `ARCHITECTURE_EL.md` (αρχιτεκτονική), αρχεία αποτελεσμάτων `*.json`, `PolicyGuard_One_Pager_EL.docx`, `presentation/` (`index.html` και `PolicyGuard_Presentation.pptx`), `figures/`, `episodes/`
- `examples/reg-e/`: το `policyguard init` μία φορά στο κείμενο του Regulation E (12 CFR 1005.6 και 1005.11, αυτούσιο από το eCFR) για βοηθό τράπεζας που χειρίζεται αμφισβητήσεις συναλλαγών· η πύλη που έγραψε αποφασίζει 30 από τις 50 κλήσεις, επισημασμένες από τον κανονισμό εκ των προτέρων, όπως ορίζει ο κανονισμός, και το `run.py` γράφει την αιτία καθεμιάς από τις άλλες 20 (`python examples/reg-e/run.py`)

## Εκτέλεση (Python 3.12 και uv)

```text
uv sync --extra dev --locked
uv run --locked python scripts/install_opa.py
uv run --locked python -m scripts.install_benchmarks --carbench --skip-dataset
uv run --locked --extra dev python -m pytest -q
uv run --locked python -m scripts.demo rule --el
uv run --locked python -m scripts.demo hijack --el
uv run --locked python -m scripts.demo clinic --el
uv run --locked python -m policyguard.cli lab refund-demo
uv run --locked python -m policyguard.cli lab serve --database .tools/web/<νέα-βάση>.sqlite3 --scripted-agent
```

Το `lab serve` τυπώνει τους κωδικούς των λογαριασμών (customer, support, manager, admin) και ανοίγει στο http://127.0.0.1:8000.
Με `--scripted-agent` ο πράκτορας υποστήριξης είναι σταθερό σενάριο χωρίς κλειδί μοντέλου, με σήμανση SCRIPTED: το πρώτο
μήνυμα του πελάτη παίρνει επιστροφή 400 EUR (ζητά επιβεβαίωση), το δεύτερο 300 EUR (περιμένει έγκριση διευθυντή, ό,τι κι
αν γράψει ο πελάτης). Για ζωντανό μοντέλο: `--agent-config <αρχείο>` αντί για `--scripted-agent`.

Ο πυρήνας εγκαθίσταται μόνο με το pydantic· η εφαρμογή web και τα benchmarks είναι τα extras `web` και `bench` (το `dev`
τα περιλαμβάνει όλα). Το εγκατεστημένο πακέτο περιέχει τις πολιτικές και τα αποτελέσματα και τρέχει χωρίς το αποθετήριο:
`policyguard init`, `policyguard install-opa`, `policyguard compile`, `policyguard decide`, `policyguard lab serve`.
