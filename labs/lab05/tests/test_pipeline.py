"""Перевірки парсингу, статистик і CLI на незалежних даних."""

import json
from pathlib import Path

import pandas as pd
import pytest

from labs.lab05.analysis import analyze, clean_records, correlation
from labs.lab05.main import main, read_pages
from labs.lab05.parsing import COLUMNS, parse_page

DATA = Path(__file__).resolve().parents[1] / "data" / "variant_08"


def _row(index, **fields):
    record = {
        "source_file": "page_1.html",
        "card_index": index,
        "record_id": f"id-{index}",
        "observed_at": "2026-10-19",
        "group": "group-1",
        "x": str(index),
        "y": "30",
    }
    record.update(fields)
    return record


def _table(*records):
    return pd.DataFrame(records, columns=COLUMNS)


def _args(source, target):
    return ["--input-dir", str(source), "--output-dir", str(target)]


def test_parse_card_with_missing_value():
    """Зберегти тільки картку всередині контейнера та текстові числа."""
    html = """
    <article class="measurement" data-id="outside">ignore</article>
    <main id="measurements">
      <article class="measurement featured" data-id=" test ">
        <time datetime="2026-10-19">visible label</time>
        <span class="group"> group-1 </span><span class="x"> 2,5 </span>
      </article>
    </main>
    """
    assert parse_page(html, "page_1.html") == [
        _row(1, record_id="test", x="2,5", y="")
    ]


@pytest.mark.parametrize(
    "html", ["<html></html>", '<main id="measurements"></main>']
)
def test_missing_structure(html):
    """Відхилити сторінку без карток."""
    with pytest.raises(ValueError, match="page_1.html"):
        parse_page(html, "page_1.html")


def test_cleaning_with_missing_and_decimal():
    """Розрізнити пропуск, нуль та неправильний числовий текст."""
    raw = _table(
        _row(1, x="0", y="12,5"),
        _row(2, y="—"),
        _row(3, y="abc"),
        _row(4, y="0"),
        _row(5, y=""),
    )
    clean, rejected, quality = clean_records(raw)
    assert clean["record_id"].tolist() == ["id-1", "id-2", "id-4", "id-5"]
    assert clean["y"].iloc[0] == 12.5
    assert pd.isna(clean["y"].iloc[1])
    assert clean["y"].iloc[2] == 0
    assert pd.isna(clean["y"].iloc[3])
    assert rejected["y"].tolist() == ["abc"]
    assert rejected["reason"].tolist() == ["Некоректне число y"]
    assert quality == {
        "raw_count": 5,
        "rejected_count": 1,
        "duplicate_count": 0,
        "clean_count": 4,
        "missing_y_count": 2,
    }


@pytest.mark.parametrize(
    ("field", "value", "reason"),
    [
        ("record_id", " ", "record_id"),
        ("observed_at", "2026-02-30", "observed_at"),
        ("observed_at", "2026-2-03", "observed_at"),
        ("group", "group-5", "group"),
        ("x", "", "число x"),
        ("x", "-1", "число x"),
        ("x", "inf", "число x"),
        ("y", "NaN", "число y"),
        ("y", "-1", "число y"),
        ("y", "1e999", "число y"),
    ],
)
def test_invalid_fields(field, value, reason):
    """Відхилити рядок із конкретною причиною."""
    raw = _table(_row(1, **{field: value}))
    clean, rejected, quality = clean_records(raw)
    assert clean.empty and quality["rejected_count"] == 1
    assert reason in rejected["reason"].iloc[0]
    assert rejected[field].iloc[0] == value


def test_first_valid_duplicate():
    """Відхилити помилку до усунення повторних придатних записів."""
    raw = _table(
        _row(1, record_id="same", x="-1"),
        _row(2, record_id="same", y="15"),
        _row(3, record_id="same", y="90", source_file="page_2.html"),
    )
    clean, rejected, quality = clean_records(raw)
    assert clean["card_index"].tolist() == [2]
    assert clean["y"].tolist() == [15]
    assert clean["source_file"].tolist() == ["page_1.html"]
    assert rejected["card_index"].tolist() == [1]
    assert quality["duplicate_count"] == 1


def test_control_example():
    """Відтворити контрольний приклад методички на трьох рядках."""
    _, rejected, grouped, result = analyze(
        _table(_row(1, y="10"), _row(2, y=""), _row(3, y="30")), 8, 30
    )
    assert rejected.empty
    assert grouped.iloc[0].to_dict() == {
        "group": "group-1",
        "rows": 3,
        "known_y": 2,
        "missing_y": 1,
        "mean_y": 20,
        "median_y": 20,
        "above_count": 1,
    }
    assert result["numpy_summary"] == {"mean_y": 20, "std_y": 10}
    assert result["correlation"]["overall"] == {
        "pairs": 2,
        "r": None,
        "status": "insufficient_data",
    }


def test_negative_correlation():
    """Отримати r=-1 на трьох парних спостереженнях."""
    data = pd.DataFrame({"x": [1, 2, 3], "y": [3, 2, 1]})
    result = correlation(data)
    assert result["status"] == "ok"
    assert result["r"] == pytest.approx(-1)


def test_correlation_keeps_pairs():
    """Виключити неповну пару разом з її x."""
    data = pd.DataFrame({"x": [1, 100, 2, 3], "y": [3, None, 2, 1]})
    result = correlation(data)
    assert result["pairs"] == 3
    assert result["r"] == pytest.approx(-1)


@pytest.mark.parametrize(
    ("x", "y", "status"),
    [
        ([1, 1], [2, 3], "insufficient_data"),
        ([1, 1, 1], [2, 3, 4], "constant_input"),
        ([1, 2, 3], [4, 4, 4], "constant_input"),
    ],
)
def test_undefined_correlation(x, y, status):
    """Розрізнити недостатню кількість і сталі значення."""
    assert correlation(pd.DataFrame({"x": x, "y": y})) == {
        "pairs": len(x),
        "r": None,
        "status": status,
    }


def test_every_y_missing():
    """Зберегти чисті рядки навіть без відомих y."""
    _, _, grouped, result = analyze(
        _table(_row(1, y=""), _row(2, y="—")), 8, 500
    )
    assert result["numpy_summary"] == {"mean_y": None, "std_y": None}
    assert result["correlation"]["overall"] == {
        "pairs": 0,
        "r": None,
        "status": "insufficient_data",
    }
    assert grouped["above_count"].tolist() == [0]
    assert grouped["known_y"].tolist() == [0]
    assert pd.isna(grouped["mean_y"].iloc[0])
    assert pd.isna(grouped["median_y"].iloc[0])


def test_real_variant(tmp_path):
    """Перевірити фактичні чотири файли та незалежні очікувані числа."""
    output = tmp_path / "result"
    assert main(_args(DATA, output)) == 0
    assert {path.name for path in output.iterdir()} == {
        "clean.csv",
        "rejected.csv",
        "group_summary.csv",
        "summary.json",
    }
    summary = json.loads((output / "summary.json").read_text("utf-8"))
    assert summary["variant"] == 8 and summary["threshold"] == 500
    assert summary["quality"] == {
        "raw_count": 40,
        "rejected_count": 4,
        "duplicate_count": 2,
        "clean_count": 34,
        "missing_y_count": 2,
    }
    grouped = pd.read_csv(output / "group_summary.csv")
    assert grouped["rows"].tolist() == [9, 9, 8, 8]
    assert grouped["known_y"].tolist() == [8, 8, 8, 8]
    assert grouped["mean_y"].tolist() == [375, 400, 425, 450]
    assert grouped["median_y"].tolist() == [375, 400, 425, 450]
    assert grouped["above_count"].tolist() == [3, 3, 3, 4]
    assert summary["numpy_summary"]["mean_y"] == pytest.approx(412.5)
    assert summary["numpy_summary"]["std_y"] == pytest.approx(
        25 * ((32**2 - 1) / 12) ** 0.5
    )
    corr = summary["correlation"]
    assert corr["overall"]["pairs"] == 32
    assert corr["by_group"]["group-2"]["r"] == pytest.approx(1)
    assert corr["by_group"]["group-4"] == {
        "pairs": 8,
        "r": None,
        "status": "constant_input",
    }
    clean = pd.read_csv(output / "clean.csv")
    assert clean["record_id"].tolist() == [f"V08-{i:03}" for i in range(1, 35)]
    assert clean["card_index"].iloc[0] == 1
    assert clean["source_file"].iloc[0] == "page_1.html"
    assert clean["y"].isna().sum() == 2
    assert len(pd.read_csv(output / "rejected.csv")) == 4


def test_two_pages_order():
    """Зберегти порядок і джерело всіх 40 первинних карток."""
    raw = read_pages(DATA)
    assert (
        raw["source_file"].tolist()
        == ["page_1.html"] * 20 + ["page_2.html"] * 20
    )
    assert raw["card_index"].tolist() == list(range(1, 21)) * 2
    assert raw["y"].iloc[0] == "25,00"


def test_does_not_overwrite(tmp_path, capsys):
    """Відмовитися від непорожнього каталогу без зміни файла."""
    old = tmp_path / "summary.json"
    old.write_text("keep")
    assert main(_args(DATA, tmp_path)) == 1
    assert old.read_text() == "keep"
    assert list(tmp_path.iterdir()) == [old]
    assert "непорожній" in capsys.readouterr().err


@pytest.mark.parametrize("problem", ["missing", "encoding", "structure"])
def test_input_errors(tmp_path, capsys, problem):
    """Не створювати вихідні файли після помилки читання."""
    source = tmp_path / "input"
    source.mkdir()
    (source / "page_1.html").write_bytes((DATA / "page_1.html").read_bytes())
    second = source / "page_2.html"
    if problem == "encoding":
        second.write_bytes(b"\xff")
    elif problem == "structure":
        second.write_text("<html></html>")
    output = tmp_path / "output"
    assert main(_args(source, output)) == 1
    assert str(second) in capsys.readouterr().err
    assert not output.exists()


def test_all_invalid():
    """Не формувати звіт із набору без придатних рядків."""
    with pytest.raises(ValueError, match="немає придатних"):
        analyze(_table(_row(1, x="-1")), 8, 500)


def test_overflow():
    """Не приймати нескінченні результати обчислення."""
    with pytest.raises(ValueError, match="Помилка обчислення"):
        analyze(_table(_row(1, y="1e308"), _row(2, y="0")), 8, 500)


def test_write_error(tmp_path, monkeypatch, capsys):
    """Повідомити про неповний запис без повідомлення про успіх."""
    original = pd.DataFrame.to_csv

    def fail_second(frame, path, *args, **kwargs):
        if Path(path).name == "rejected.csv":
            raise OSError("test write failure")
        return original(frame, path, *args, **kwargs)

    monkeypatch.setattr(pd.DataFrame, "to_csv", fail_second)
    output = tmp_path / "result"
    assert main(_args(DATA, output)) == 1
    captured = capsys.readouterr()
    assert "результат неповний" in captured.err
    assert captured.out == ""
    assert {p.name for p in output.iterdir()} == {"clean.csv"}
