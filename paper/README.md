# The Clausegate paper

`main.tex` is the paper. Its numbers are read from the repository's result files. Nothing in `tables/` is written by
hand.

| File | What it is |
|---|---|
| `main.tex` | The paper: plain `article` class with natbib and booktabs. |
| `refs.bib` | The references. Each entry was checked against the page in its `url` field. |
| `make_tables.py` | Writes `tables/*.tex` from the result files. Each table file names its sources at the top. |
| `tables/macros.tex` | The numbers the text uses, one `\newcommand` each, with the file it comes from. |
| `data/examples.json` | The examples' labelled calls, decided by their shipped gates (written by `--run-examples`). |

## Rebuild the tables

From the repository root:

```sh
python paper/make_tables.py
```

This needs only the standard library. It reads:

- `docs/tau2_compiled_results.json` and `evaluation/tau2_compiled_results_spec.json`;
- `docs/tau2_compiled/<domain>/`;
- `evaluation/tau2_<domain>_grid.json` and `policies/external/tau2/<domain>-facts.json`;
- `examples/*/`, `evaluation/labels/strata.json` and `paper/data/examples.json`.

The examples are decided by their shipped gates. That step needs the package and its dependencies, so it is a
separate flag:

```sh
PYTHONPATH=backend python paper/make_tables.py --run-examples
```

It imports each example's `run.py`, decides every labelled call, writes `paper/data/examples.json` and then writes
the tables. Run it again after a gate or an example changes.

## Build the PDF

```sh
cd paper
latexmk -pdf main.tex          # or: pdflatex main && bibtex main && pdflatex main && pdflatex main
```

The build needs a TeX distribution with `lmodern`, `microtype`, `booktabs`, `natbib`, `tikz`, `capt-of`, `url` and
`hyperref`. TeX Live's `latex-recommended`, `latex-extra` and `fonts-recommended` sets, plus `lmodern`, have them all.

For arXiv, upload `main.tex`, `main.bbl`, `refs.bib` and the `tables/` folder.

To move to the ACL or NeurIPS style, change the `\documentclass`, `geometry` and `\bibliographystyle` lines. The
body uses only `\citet` and `\citep` for citations.

## Results still to come

Four results are being produced. Until a result's file exists, `make_tables.py` skips its table and says why. The
paper then shows a red box naming the file it expects. When the file appears, rerun the commands above and the table
takes the box's place. The text around each table also has a red box (`\todo{...}` in `main.tex`); replace it by
hand.

| Result | Expected file | Table |
|---|---|---|
| All arms run at the same time for three agent models (nemotron-super, kimi-k3.1-pro, mistral-large-4) | New blocks in `docs/tau2_compiled_results.json`. Each block has `agent_model`, or the model's name in `what`. | `tables/models.tex` |
| Ablations: three compiles vs. one, consensus vs. a random compile, a person's answers, refusal reasons on and off | `docs/ablations.json`. Entries are either results blocks (`what`, `arms`) or grid scores (`what`, `right`, `of`, `wrongly_allowed`, `wrongly_refused`); see the `ablations` docstring in `make_tables.py`. | `tables/ablations.tex` |
| Three outside policies with labelled calls: DOT airline refunds (14 CFR 260), Regulation E (12 CFR 1005), GDPR Articles 12, 15 and 17 | `examples/dot-refunds/`, `examples/reg-e/`, `examples/gdpr-requests/`. Each has `policy.md`, `tools.json` and a `run.py` whose `main()` returns `(call, decision, right)` like Larkspur's. Then run `--run-examples`. | `tables/outside.tex` |
| People's labels of the 203 sampled episodes against the violation counters, with kimi-k3.1-pro as a second rater | `evaluation/labels/agreement.json`, from `python -m evaluation.labels.agreement --labels <folder> --out evaluation/labels/agreement.json` | `tables/agreement.tex`, `tables/raters.tex` |
