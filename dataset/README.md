# Dataset folder

`phishing_dataset.csv` is **not included** in this project. You create it with one command
(see the main README, step 4). It is built from a public dataset, so the numbers you report
come from real data.

Expected format of `phishing_dataset.csv`:

| column | meaning |
|--------|---------|
| `url`   | the URL text |
| `label` | `1` = phishing, `0` = legitimate |

Source dataset: **PhiUSIIL Phishing URL Dataset**, UCI Machine Learning Repository.
Prasad, A. & Chandra, S. (2024). doi:10.1016/j.cose.2023.103545. License: CC BY 4.0.
https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset

Only the URL text and the label are used. No website is visited.
