# Scoring

`honeyjar report` turns scan findings into a 0–100 credential hygiene score and
a letter grade. The score depends only on each finding's **source** (the
detector that found it, such as `npm` or `aws`) and **risk** level, so the same
findings always give the same score. The implementation is
[`src/honeyjar/score.py`](../src/honeyjar/score.py).

## Formula

**1. Weight each finding by risk.**

| Risk     | Weight *w* |
| -------- | ---------: |
| critical |         25 |
| high     |         10 |
| medium   |          4 |
| low      |          1 |

Risk already includes the permission rule: a group- or world-readable file
raises a finding one level before it is scored.

**2. Add up each source with diminishing penalties.** Sort a source's weights
from largest to smallest, *w*₁ ≥ *w*₂ ≥ … ≥ *w*ₙ. The source penalty is

> *P*ₛ = min(40, *w*₁ + *w*₂·½ + *w*₃·¼ + … + *w*ₙ·½ⁿ⁻¹)

Each extra finding in the same source counts half as much as the previous one,
and one source can never contribute more than 40 points, so a single leaky
file cannot dominate the score.

**3. Add the sources.**

> *P* = Σ *P*ₛ over all sources with findings

**4. Map to 0–100.**

> score = ⌊ 100 · 60 / (60 + *P*) + ½ ⌋

That is, round half up. 60 penalty points halve the score. The curve never
reaches 0, so fixing something on a badly exposed machine still moves the
score. No findings gives 100.

**5. Grade.**

| Score  | Grade |
| ------ | ----- |
| 90–100 | A     |
| 80–89  | B     |
| 70–79  | C     |
| 60–69  | D     |
| 0–59   | F     |

## Consequences

- One critical finding gives 71 (C). Two critical findings in different
  sources give 55 (F).
- One source alone can bring the score no lower than 60 (D): 100 · 60 / 100.
- Adding a finding never raises the score; removing one never lowers it.
- Fixing a source with several findings helps most when you clear all of them,
  because the first (heaviest) finding counts in full.

## What the score does not measure

The score counts credentials that are exposed now. Package-manager safety
settings (install scripts off, release cooldowns) make the next attack less
likely without removing any credential, so they do not change the score.

Permission fixes do change it, because a group- or world-readable file raises
a finding's risk. So does removing shell history lines, which removes the
history findings. After `honeyjar harden --apply`, if no finding was fixed,
added or changed risk, honeyjar says so instead of printing an unchanged
score. There is deliberately no bonus for settings: the score would then
depend on configuration as well as exposure, and snapshots taken before and
after a settings change would no longer be comparable.

## Worked examples

These are checked by `tests/test_score.py`.

| Findings                                  | Source penalties     | *P*  | Score | Grade |
| ----------------------------------------- | -------------------- | ---- | ----: | ----- |
| none                                      | none                 | 0    |   100 | A     |
| 1 low (npm)                               | npm 1                | 1    |    98 | A     |
| 1 medium (npm)                            | npm 4                | 4    |    94 | A     |
| 1 high (npm)                              | npm 10               | 10   |    86 | B     |
| 1 critical (npm)                          | npm 25               | 25   |    71 | C     |
| 2 critical (npm)                          | npm 25 + 12.5        | 37.5 |    62 | D     |
| 1 critical (npm), 1 critical (aws)        | npm 25, aws 25       | 50   |    55 | F     |
| 50 critical (npm)                         | npm capped at 40     | 40   |    60 | D     |
| 2 high (ssh), 1 medium (dotenv)           | ssh 10 + 5, dotenv 4 | 19   |    76 | C     |

The test fixture home (`tests/fixtures/fake_home`, owner-only permissions) has
33 findings across 15 sources. Its penalty is 426.25 and it scores 12 (F).
