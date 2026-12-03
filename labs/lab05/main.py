"""CLI для аналізу двох HTML-сторінок варіанта 8."""

import argparse
import json
import sys
from pathlib import Path

import pandas as pd

from labs.lab05.analysis import analyze
from labs.lab05.parsing import COLUMNS, parse_page
from shared.student import VARIANT_NUMBER

THRESHOLD = 500
SUPPORTED_VARIANT = 8
PAGES = ("page_1.html", "page_2.html")


def read_pages(input_dir: Path) -> pd.DataFrame:
    """Прочитати файли в установленому порядку та зібрати DataFrame."""
    records = []
    for name in PAGES:
        path = input_dir / name
        try:
            html = path.read_text(encoding="utf-8")
            records.extend(parse_page(html, name))
        except (OSError, UnicodeError, ValueError) as error:
            raise ValueError(f"{path}: {error}") from error
    return pd.DataFrame(records, columns=COLUMNS)


def prepare_results(input_dir: Path) -> tuple:
    """Прочитати й проаналізувати дані до створення результатів."""
    raw = read_pages(input_dir)
    try:
        return analyze(raw, VARIANT_NUMBER, THRESHOLD)
    except ValueError as error:
        raise ValueError(f"{input_dir}: {error}") from error


def write_results(output_dir: Path, results: tuple) -> None:
    """Записати результати без перезапису наявних файлів."""
    clean, rejected, grouped, summary = results
    serialized = (
        json.dumps(summary, ensure_ascii=False, allow_nan=False, indent=2)
        + "\n"
    )
    output_dir.mkdir(parents=True, exist_ok=True)
    if any(output_dir.iterdir()):
        raise ValueError(f"{output_dir}: каталог результатів непорожній.")
    try:
        for name, frame in (
            ("clean.csv", clean),
            ("rejected.csv", rejected),
            ("group_summary.csv", grouped),
        ):
            frame.to_csv(
                output_dir / name, index=False, encoding="utf-8", mode="x"
            )
        with (output_dir / "summary.json").open("x", encoding="utf-8") as file:
            file.write(serialized)
    except (OSError, ValueError) as error:
        raise ValueError(
            f"{output_dir}: запис не вдався, результат неповний: {error}"
        ) from error


def main(argv: list[str] | None = None) -> int:
    """Прийняти аргументи, виконати аналіз і повідомити про результат."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input-dir", required=True, type=Path)
    parser.add_argument("--output-dir", required=True, type=Path)
    args = parser.parse_args(argv)
    if VARIANT_NUMBER != SUPPORTED_VARIANT:
        parser.error("Реалізовано лише варіант 8.")
    try:
        results = prepare_results(args.input_dir)
        write_results(args.output_dir, results)
    except (OSError, UnicodeError, ValueError) as error:
        print(f"Помилка: {error}", file=sys.stderr)
        return 1
    print(f"Готово: {args.output_dir}")
    for key, value in results[3]["quality"].items():
        print(f"{key}: {value}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
