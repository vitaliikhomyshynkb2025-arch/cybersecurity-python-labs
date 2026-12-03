"""Очищення таблиці, групові зведення та числовий аналіз."""

import re
from datetime import date

import numpy as np
import pandas as pd
from scipy.stats import pearsonr

GROUPS = {f"group-{index}" for index in range(1, 5)}
MISSING_Y = {"", "—"}


def _date(value: str) -> date | None:
    if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", value):
        return None
    try:
        return date.fromisoformat(value)
    except ValueError:
        return None


def _numeric(series: pd.Series) -> pd.Series:
    return pd.to_numeric(
        series.str.replace(",", ".", regex=False), errors="coerce"
    ).astype(float)


def _valid_number(series: pd.Series) -> pd.Series:
    return np.isfinite(series) & (series >= 0)


def _mark(reason: pd.Series, invalid: pd.Series, message: str) -> None:
    reason.loc[reason.eq("") & invalid] = message


def clean_records(
    raw: pd.DataFrame,
) -> tuple[pd.DataFrame, pd.DataFrame, dict]:
    """Відхилити помилки до видалення повторів та зберегти пропуски."""
    data = raw.copy()
    for name in ("record_id", "observed_at", "group", "x", "y"):
        data[name] = data[name].str.strip()

    dates = data["observed_at"].map(_date)
    x = _numeric(data["x"])
    y = _numeric(data["y"])
    missing = data["y"].isin(MISSING_Y)

    reason = pd.Series("", index=data.index, dtype="object")
    _mark(reason, data["record_id"].eq(""), "Порожній record_id")
    _mark(reason, dates.isna(), "Некоректна дата observed_at")
    _mark(reason, ~data["group"].isin(GROUPS), "Некоректна group")
    _mark(reason, ~_valid_number(x), "Некоректне число x")
    _mark(reason, ~missing & ~_valid_number(y), "Некоректне число y")

    valid = reason.eq("")
    rejected = raw.loc[~valid].copy()
    rejected["reason"] = reason.loc[~valid]
    data["observed_at"] = dates
    data["x"] = x
    data["y"] = y.mask(missing)
    accepted = data.loc[valid]
    clean = accepted.drop_duplicates(
        subset="record_id", keep="first"
    ).reset_index(drop=True)
    quality = {
        "raw_count": len(raw),
        "rejected_count": len(rejected),
        "duplicate_count": len(accepted) - len(clean),
        "clean_count": len(clean),
        "missing_y_count": int(clean["y"].isna().sum()),
    }
    if quality["raw_count"] != sum(
        quality[key]
        for key in ("rejected_count", "duplicate_count", "clean_count")
    ):
        raise ValueError("Порушено баланс кількості записів.")
    return clean, rejected, quality


def _finite(value: float, name: str) -> float:
    if not np.isfinite(value):
        raise ValueError(f"Помилка обчислення: {name} не є скінченним.")
    return float(value)


def group_summary(clean: pd.DataFrame, threshold: float) -> pd.DataFrame:
    """Обчислити показники для кожної наявної групи."""
    data = clean.assign(above=clean["y"].ge(threshold).fillna(False))
    summary = (
        data.groupby("group", sort=True)
        .agg(
            rows=("y", "size"),
            known_y=("y", "count"),
            mean_y=("y", "mean"),
            median_y=("y", "median"),
            above_count=("above", "sum"),
        )
        .reset_index()
    )
    summary["missing_y"] = summary["rows"] - summary["known_y"]
    for name in ("mean_y", "median_y"):
        for value in summary.loc[summary["known_y"].gt(0), name]:
            _finite(value, name)
    return summary[
        [
            "group",
            "rows",
            "known_y",
            "missing_y",
            "mean_y",
            "median_y",
            "above_count",
        ]
    ]


def numpy_summary(clean: pd.DataFrame) -> dict:
    """Обчислити середнє та стандартне відхилення відомих y."""
    values = clean["y"].dropna().to_numpy(dtype=float)
    if not len(values):
        return {"mean_y": None, "std_y": None}
    if not np.isfinite(values).all():
        raise ValueError("Помилка обчислення: нескінченні вхідні числа.")
    with np.errstate(over="ignore", invalid="ignore"):
        mean = np.mean(values)
        std = np.std(values, ddof=0)
    return {"mean_y": _finite(mean, "mean_y"), "std_y": _finite(std, "std_y")}


def correlation(clean: pd.DataFrame) -> dict:
    """Оцінити лінійний зв'язок за повними парами одного рядка."""
    pairs = clean.loc[clean[["x", "y"]].notna().all(axis=1), ["x", "y"]]
    count = len(pairs)
    if count < 3:
        return {"pairs": count, "r": None, "status": "insufficient_data"}
    x = pairs["x"].to_numpy(dtype=float)
    y = pairs["y"].to_numpy(dtype=float)
    if not (np.isfinite(x).all() and np.isfinite(y).all()):
        raise ValueError("Помилка обчислення: нескінченна пара.")
    if np.all(x == x[0]) or np.all(y == y[0]):
        return {"pairs": count, "r": None, "status": "constant_input"}
    with np.errstate(over="ignore", invalid="ignore"):
        result = pearsonr(x, y).statistic
    return {"pairs": count, "r": _finite(result, "r"), "status": "ok"}


def analyze(
    raw: pd.DataFrame, variant: int, threshold: float
) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame, dict]:
    """Побудувати всі чотири результати без запису файлів."""
    clean, rejected, quality = clean_records(raw)
    if clean.empty:
        raise ValueError("Після очищення немає придатних рядків.")
    grouped = group_summary(clean, threshold)
    summary = {
        "variant": variant,
        "threshold": threshold,
        "quality": quality,
        "numpy_summary": numpy_summary(clean),
        "correlation": {
            "overall": correlation(clean),
            "by_group": {
                group: correlation(rows)
                for group, rows in clean.groupby("group", sort=True)
            },
        },
    }
    return clean, rejected, grouped, summary
