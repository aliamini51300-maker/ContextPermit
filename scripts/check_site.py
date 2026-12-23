"""Dependency-free checks for the static project website."""
from __future__ import annotations

import xml.etree.ElementTree as ET
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import unquote, urlsplit


ROOT = Path(__file__).resolve().parents[1]
SITE = ROOT / "site"
PAGE = SITE / "index.html"


class SiteParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.ids: set[str] = set()
        self.duplicates: set[str] = set()
        self.links: list[tuple[str, str]] = []
        self.external_blank_without_rel: list[str] = []
        self.html_lang = ""
        self.title_text = ""
        self.in_title = False
        self.meta_names: set[str] = set()
        self.landmarks: set[str] = set()
        self.label_targets: set[str] = set()
        self.form_controls: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = dict(attrs)
        if tag == "html":
            self.html_lang = values.get("lang") or ""
        if tag == "title":
            self.in_title = True
        if tag == "meta":
            name = (values.get("name") or "").lower()
            if name:
                self.meta_names.add(name)
        if tag in {"main", "nav", "header", "footer"}:
            self.landmarks.add(tag)
        if tag == "label" and values.get("for"):
            self.label_targets.add(values["for"])
        if tag in {"input", "select", "textarea"}:
            control_id = values.get("id")
            if control_id:
                self.form_controls.append(control_id)

        element_id = values.get("id")
        if element_id:
            if element_id in self.ids:
                self.duplicates.add(element_id)
            self.ids.add(element_id)
        if tag in {"a", "link", "script"}:
            target = values.get("href") or values.get("src")
            if target:
                self.links.append((tag, target))
        if tag == "a" and values.get("target") == "_blank":
            rel = set((values.get("rel") or "").lower().split())
            if not {"noopener", "noreferrer"}.issubset(rel):
                self.external_blank_without_rel.append(values.get("href", "(missing href)"))

    def handle_endtag(self, tag: str) -> None:
        if tag == "title":
            self.in_title = False

    def handle_data(self, data: str) -> None:
        if self.in_title:
            self.title_text += data


def main() -> int:
    parser = SiteParser()
    parser.feed(PAGE.read_text(encoding="utf-8"))
    errors: list[str] = []

    if parser.duplicates:
        errors.append(f"Duplicate HTML IDs: {', '.join(sorted(parser.duplicates))}")
    if not parser.html_lang:
        errors.append("The root html element must declare a language.")
    if not parser.title_text.strip():
        errors.append("The page must have a non-empty title.")
    for required_meta in {"viewport", "description"}:
        if required_meta not in parser.meta_names:
            errors.append(f"Missing required meta name: {required_meta}")
    if "main" not in parser.landmarks or "nav" not in parser.landmarks:
        errors.append("The page must include main and nav landmarks.")
    unlabeled = sorted(set(parser.form_controls) - parser.label_targets)
    if unlabeled:
        errors.append(f"Form controls without associated labels: {', '.join(unlabeled)}")

    required_ids = {"home", "why", "playground", "integrations", "quickstart", "security"}
    missing_ids = required_ids - parser.ids
    if missing_ids:
        errors.append(f"Missing required sections: {', '.join(sorted(missing_ids))}")

    for tag, target in parser.links:
        parsed = urlsplit(target)
        if parsed.scheme or parsed.netloc or target.startswith(("data:", "mailto:", "tel:")):
            continue
        if target.startswith("#"):
            anchor = unquote(target[1:])
            if anchor and anchor not in parser.ids:
                errors.append(f"Broken in-page link: {target}")
            continue
        path = unquote(parsed.path)
        if not path:
            continue
        local_path = (SITE / path).resolve()
        if not local_path.is_relative_to(SITE.resolve()):
            errors.append(f"Link escapes site directory: {target}")
        elif not local_path.exists():
            errors.append(f"Missing local asset: {target} (from <{tag}>)")

    if parser.external_blank_without_rel:
        errors.append(
            "Links using target=_blank must include rel=noopener noreferrer: "
            + ", ".join(parser.external_blank_without_rel)
        )

    try:
        ET.parse(SITE / "sitemap.xml")
    except (ET.ParseError, OSError) as exc:
        errors.append(f"Invalid sitemap.xml: {exc}")

    robots = (SITE / "robots.txt").read_text(encoding="utf-8")
    if "Sitemap: https://aliamini51300-maker.github.io/ContextPermit/sitemap.xml" not in robots:
        errors.append("robots.txt does not advertise the canonical sitemap")

    if errors:
        print("Website validation failed:")
        for error in errors:
            print(f"- {error}")
        return 1

    print(
        f"Website validation passed: {len(parser.ids)} unique IDs, "
        f"{len(parser.links)} links, sitemap and robots.txt valid."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
