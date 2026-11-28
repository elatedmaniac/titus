"""Select substantive methodology passages while preserving source identity."""

import copy
import re


def passage_score(hit):
    citation = hit.get("citation", {})
    headings = " ".join(citation.get("headings") or []).lower()
    text = hit.get("text", "")
    score = float(hit.get("score", 0))
    if re.search(r"\b(index|bibliograph\w*|references|contents|title page)\b", headings):
        score -= 0.5
    if len(text.split()) < 35:
        score -= 0.15
    if re.search(
        r"forecast|cross.validation|training|test set|held.out|time series|na.ve", text, re.I
    ):
        score += 0.05
    return score


def select_passages(hits, limit):
    selected = sorted(hits, key=passage_score, reverse=True)[:limit]
    output = copy.deepcopy(selected)
    for hit in output:
        c = hit["citation"]
        original = c.get("title") or c.get("filename", "")
        title = {
            "James-G.-et-al.-2nd-edition-Springer-2021": "An Introduction to Statistical Learning (2nd edition, 2021)",
            "ISLR_First_Printing": "An Introduction to Statistical Learning (1st edition)",
            "ESLII": "The Elements of Statistical Learning (2nd edition)",
        }.get(original.removesuffix(".pdf"))
        if title:
            c["title"] = title
            c["short"] = title
            c["mla"] = f"{title} [catalog title: {original}]"
    return output
