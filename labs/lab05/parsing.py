"""Виділення первинних записів із локального HTML."""

from bs4 import BeautifulSoup, Tag

COLUMNS = [
    "source_file",
    "card_index",
    "record_id",
    "observed_at",
    "group",
    "x",
    "y",
]


def _text(card: Tag, selector: str) -> str:
    element = card.select_one(selector)
    return element.get_text(" ", strip=True) if element else ""


def _attribute(element: Tag | None, name: str) -> str:
    return str(element.get(name, "")).strip() if element else ""


def parse_page(html: str, source_file: str) -> list[dict]:
    """Розібрати картки одного контейнера без читання файлів."""
    soup = BeautifulSoup(html, "html.parser")
    cards = soup.select("main#measurements article.measurement")
    if not cards:
        raise ValueError(f"{source_file}: немає контейнера або карток.")
    return [
        {
            "source_file": source_file,
            "card_index": index,
            "record_id": _attribute(card, "data-id"),
            "observed_at": _attribute(card.select_one("time"), "datetime"),
            "group": _text(card, ".group"),
            "x": _text(card, ".x"),
            "y": _text(card, ".y"),
        }
        for index, card in enumerate(cards, start=1)
    ]
