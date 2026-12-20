"""Apply the dataset's ground-truth labelling rules to log lines.

The YAML file holds rules. Each rule has a label and a list of text patterns
(AND: every pattern must appear). Matching ignores case. A '%' in a pattern is
a wildcard (SQL LIKE style); since we test "contains", we simply drop it.

Uses only the standard library (the YAML is simple enough to read with a regex).
"""
import re


def load_rules(path):
    txt = open(path, encoding="utf-8").read()
    rules = []
    for block in re.split(r"\n(?=- id:)", txt)[1:]:
        label = re.search(r"ground_truth_label:\s*(\S+)", block).group(1)
        pats = [p.replace("%", "").lower() for p in re.findall(r'^\s+-\s+"(.*)"\s*$', block, re.M)]
        rules.append((label, [p for p in pats if p]))
    return rules


def labels_for(line, rules):
    """Return the set of labels whose patterns all appear in the line."""
    low = line.lower()
    return {label for label, pats in rules if pats and all(p in low for p in pats)}
