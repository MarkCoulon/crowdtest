"""Read HTML forms the way a browser would, so a step can submit one."""
# html.parser only, tolerates broken HTML; file inputs are ignored (no uploads).

from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import urlsplit

SKIPPED_INPUTS = {"button", "file", "reset"}
NAME_ONLY_INPUTS = {"submit", "image"}  # not sent by default, but set= may name them
TICK_INPUTS = {"checkbox", "radio"}


class FormError(ValueError):
    """The form asked for is missing, ambiguous, or the fields given do not exist in it."""


@dataclass
class Form:
    """One HTML form: where it goes, the fields a browser sends untouched, and every field name it has."""

    action: str = ""
    method: str = "GET"
    id: str = ""
    name: str = ""
    fields: list[tuple[str, str]] = field(default_factory=list)
    names: set[str] = field(default_factory=set)
    has_password: bool = False

    def describe(self) -> str:
        """A short description for error messages: action and field names."""
        return f"action {self.action or '(same page)'!r} with fields {sorted(self.names)}"


def _apply(form: Form, name: str, value: str | None, password: bool = False, single: bool = False) -> None:
    """Add a control to a form; None records the name only (unchecked box, button). single keeps the last of a radio group."""
    form.names.add(name)
    form.has_password = form.has_password or password
    if value is not None:
        if single:
            form.fields = [pair for pair in form.fields if pair[0] != name]
        form.fields.append((name, value))


class _Parser(HTMLParser):
    """Collect forms with their default values, plus the csrf meta tag if present."""

    def __init__(self) -> None:
        """Start with no forms and nothing open."""
        super().__init__()
        self.forms: list[Form] = []
        self.csrf: str | None = None
        self.current: Form | None = None
        self.outside: list[tuple[str, str, str | None, bool, bool]] = []  # controls with form="id", resolved at the end
        self.select: dict | None = None
        self.option: dict | None = None
        self.textarea: dict | None = None

    def record(self, owner: "Form | str | None", name: str, value: str | None, password: bool = False,
               single: bool = False) -> None:
        """Attach a control to its form, or park it until the form with that id is known."""
        if isinstance(owner, Form):
            _apply(owner, name, value, password, single)
        elif owner:
            self.outside.append((owner, name, value, password, single))

    def owner_of(self, attributes: dict) -> "Form | str | None":
        """The form a control belongs to: its form="id" attribute, else the open form."""
        return attributes.get("form") or self.current

    def handle_starttag(self, tag: str, attrs: list) -> None:
        """Open a form or record a control."""
        attributes = {key: value if value is not None else "" for key, value in attrs}
        if tag == "meta" and attributes.get("name") == "csrf-token":
            self.csrf = attributes.get("content")
        elif tag == "form":
            # HTML: a form with no method submits with GET
            self.current = Form(action=attributes.get("action", ""), method=(attributes.get("method") or "GET").upper(),
                                id=attributes.get("id", ""), name=attributes.get("name", ""))
            self.forms.append(self.current)
        elif "disabled" in attributes:
            return
        elif tag == "input":
            self.add_input(attributes)
        elif tag == "button" and attributes.get("name") and (attributes.get("type") or "submit").lower() == "submit":
            self.record(self.owner_of(attributes), attributes["name"], None)
        elif tag == "select" and attributes.get("name"):
            self.select = {"owner": self.owner_of(attributes), "name": attributes["name"],
                           "multiple": "multiple" in attributes, "options": []}
        elif tag == "option" and self.select is not None:
            self.close_option()
            self.option = {"value": attributes.get("value"), "selected": "selected" in attributes, "text": ""}
        elif tag == "textarea" and attributes.get("name"):
            self.textarea = {"owner": self.owner_of(attributes), "name": attributes["name"], "text": ""}

    def add_input(self, attributes: dict) -> None:
        """Record an input's default; unchecked boxes and buttons send nothing."""
        name, kind = attributes.get("name"), (attributes.get("type") or "text").lower()
        if not name or kind in SKIPPED_INPUTS:
            return
        owner = self.owner_of(attributes)
        if kind in NAME_ONLY_INPUTS:
            self.record(owner, name, None)
        elif kind in TICK_INPUTS:
            checked = "checked" in attributes
            self.record(owner, name, attributes.get("value", "on") if checked else None, single=kind == "radio")
        else:
            self.record(owner, name, attributes.get("value", ""), password=kind == "password")

    def handle_data(self, data: str) -> None:
        """Collect the text of an open option or textarea."""
        if self.option is not None:
            self.option["text"] += data
        elif self.textarea is not None:
            self.textarea["text"] += data

    def close_option(self) -> None:
        """Finish the open option (its end tag is optional in HTML)."""
        if self.option is None or self.select is None:
            return
        value = self.option["value"]
        value = self.option["text"].strip() if value is None else value
        self.select["options"].append((value, self.option["selected"]))
        self.option = None

    def handle_endtag(self, tag: str) -> None:
        """Close an option, select, textarea or form."""
        if tag == "option":
            self.close_option()
        elif tag == "select" and self.select is not None:
            self.close_select()
        elif tag == "textarea" and self.textarea is not None:
            text = self.textarea["text"]
            self.record(self.textarea["owner"], self.textarea["name"], text[1:] if text.startswith("\n") else text)
            self.textarea = None
        elif tag == "form":
            self.current = None

    def close_select(self) -> None:
        """Send every selected option; for a single select the last selected one, else the first option."""
        self.close_option()
        select = self.select
        self.select = None
        options = select["options"]
        chosen = [value for value, selected in options if selected]
        if not select["multiple"]:
            chosen = chosen[-1:] or [value for value, _ in options[:1]]
        if not chosen:
            self.record(select["owner"], select["name"], None)
        for value in chosen:
            self.record(select["owner"], select["name"], value)


def parse_page(html: str) -> tuple[list[Form], str | None]:
    """Parse a page once: every form in order, and the csrf meta token (or None)."""
    parser = _Parser()
    parser.feed(html)
    parser.close()
    if parser.select is not None:  # page ended inside an unclosed select
        parser.close_select()
    for form_id, name, value, password, single in parser.outside:
        for form in parser.forms:
            if form.id == form_id:
                _apply(form, name, value, password, single)
    return parser.forms, parser.csrf


def choose_form(forms: list[Form], selector: str | None) -> Form:
    """Pick a form. No selector: the one with a password field, else the only form. A selector matches id, name or action path."""
    if selector is None:
        for form in forms:
            if form.has_password:
                return form
        if len(forms) == 1:
            return forms[0]
        problem = "the page has no form" if not forms else "the page has several forms and none has a password field"
    else:
        for form in forms:
            if selector and selector in (form.id, form.name, form.action) or selector == urlsplit(form.action).path:
                return form
        problem = f"no form matches {selector!r}"
    found = "; ".join(form.describe() for form in forms) or "none"
    raise FormError(f"{problem}. Forms found: {found}. Pass form= with an id, name or action path.")


def build_body(form: Form, overrides: dict | None) -> dict:
    """What a browser would send, with overrides replacing the same names. Repeated names become lists."""
    overrides = overrides or {}
    unknown = sorted(set(overrides) - form.names)
    if unknown:
        raise FormError(f"the form has no field {unknown}; its fields are {sorted(form.names)}")
    pairs = [pair for pair in form.fields if pair[0] not in overrides]
    for name, value in overrides.items():
        for item in value if isinstance(value, (list, tuple)) else [value]:
            if isinstance(item, bool):
                raise FormError(f"set[{name!r}] is a bool; pass a string such as 'on' (or None to leave the field out)")
            if item is not None:
                pairs.append((name, str(item)))
    body: dict = {}
    for name, value in pairs:
        if name not in body:
            body[name] = value
        elif isinstance(body[name], list):
            body[name].append(value)
        else:
            body[name] = [body[name], value]
    return body
