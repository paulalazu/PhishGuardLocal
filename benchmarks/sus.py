"""Score an anonymous, complete ten-item System Usability Scale CSV locally."""
import csv
import statistics
import sys


def score(answers):
    if len(answers) != 10 or any(type(x) is not int or not 1 <= x <= 5 for x in answers):
        raise ValueError("Each row must have ten integers from 1 to 5")
    return 2.5 * sum(x - 1 if i % 2 == 0 else 5 - x for i,x in enumerate(answers))


def summarize(path):
    with open(path, newline="", encoding="utf-8-sig") as f:
        rows = csv.reader(f)
        if next(rows, []) != [f"q{i}" for i in range(1,11)]:
            raise ValueError("Expect the header q1 through q10 only")
        scores = [score([int(x) for x in row]) for row in rows]
    if not scores:
        raise ValueError("No participant responses")
    return {"n":len(scores), "mean_sus":round(statistics.mean(scores),2),
            "median":statistics.median(scores),
            "sample_sd":round(statistics.stdev(scores),2) if len(scores)>1 else None}


if __name__ == "__main__":
    print(summarize(sys.argv[1]))
