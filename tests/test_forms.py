"""Tests for form parsing and body building."""

import unittest

from crowdtest.forms import FormError, build_body, choose_form, parse_page

LOGIN = """
<meta name="csrf-token" content="meta-token">
<form id="login" action="/login/" method="post">
  <input type="hidden" name="csrfmiddlewaretoken" value="abc">
  <input name="username"><input type="password" name="password">
  <input type="submit" name="go" value="Go">
</form>
<form action="/search/" method="get"><input name="q"></form>
"""

DEFAULTS = """
<form action="/f/">
  <select name="color"><option value="r">Red<option value="g" selected>Green</select>
  <select name="first"><option>One</option><option>Two</option></select>
  <select name="many" multiple><option value="a" selected>A</option><option value="b" selected>B</option></select>
  <input type="checkbox" name="on" value="yes" checked><input type="checkbox" name="off" value="yes">
  <input type="radio" name="size" value="s"><input type="radio" name="size" value="m" checked>
  <textarea name="note">
hello</textarea>
  <input type="file" name="upload">
</form>
"""


def forms_of(html: str) -> list:
    """Every form on the page."""
    return parse_page(html)[0]


class FormsTest(unittest.TestCase):
    """Parsing and body building."""

    def test_form_without_method_submits_with_get(self) -> None:
        """HTML defaults a missing method to GET."""
        forms, _ = parse_page('<form action="/f/"><input name="q"></form><form method="post"><input name="p"></form>')
        self.assertEqual([form.method for form in forms], ["GET", "POST"])

    def test_hidden_fields_are_kept_and_buttons_are_not(self) -> None:
        """A browser would send the csrf field and no submit button."""
        form = forms_of(LOGIN)[0]
        self.assertEqual(build_body(form, {"username": "ann"}),
                         {"csrfmiddlewaretoken": "abc", "password": "", "username": "ann"})

    def test_defaults_of_selects_boxes_radios_and_textareas(self) -> None:
        """Selected options, checked boxes, the checked radio and textarea text are the defaults."""
        body = build_body(forms_of(DEFAULTS)[0], {})
        self.assertEqual(body, {"color": "g", "first": "One", "many": ["a", "b"], "on": "yes", "size": "m", "note": "hello"})

    def test_unchecked_box_can_be_set(self) -> None:
        """A checkbox with no default is still a real field."""
        self.assertEqual(build_body(forms_of(DEFAULTS)[0], {"off": "yes"})["off"], "yes")

    def test_unknown_field_lists_real_names(self) -> None:
        """Setting a field the form lacks names the real ones."""
        with self.assertRaisesRegex(FormError, "usernam.*password"):
            build_body(forms_of(LOGIN)[0], {"usernam": "x"})

    def test_selector_rules(self) -> None:
        """No selector prefers the password form; selectors match id, name or action path."""
        forms = forms_of(LOGIN)
        self.assertEqual(choose_form(forms, None).action, "/login/")
        self.assertEqual(choose_form(forms, "login").action, "/login/")
        self.assertEqual(choose_form(forms, "/search/").action, "/search/")
        self.assertEqual(choose_form(forms_of(DEFAULTS), None).action, "/f/")

    def test_ambiguous_or_missing_form_is_an_error(self) -> None:
        """Several forms with no password, or no match, list what was found."""
        forms = forms_of('<form action="/a/"><input name="x"></form><form action="/b/"><input name="y"></form>')
        with self.assertRaisesRegex(FormError, "/a/.*/b/.*form="):
            choose_form(forms, None)
        with self.assertRaisesRegex(FormError, "no form matches 'zzz'"):
            choose_form(forms, "zzz")
        with self.assertRaisesRegex(FormError, "no form"):
            choose_form([], None)

    def test_parse_page_returns_forms_and_token(self) -> None:
        """One parse gives both."""
        forms, token = parse_page(LOGIN)
        self.assertEqual((len(forms), token), (2, "meta-token"))
        self.assertIsNone(parse_page("<p>hi</p>")[1])

    def test_none_skips_and_bool_is_refused(self) -> None:
        """None leaves the field out; a bool is an error that says to pass a string."""
        form = forms_of(DEFAULTS)[0]
        self.assertNotIn("on", build_body(form, {"on": None}))
        with self.assertRaisesRegex(FormError, "pass a string"):
            build_body(form, {"on": True})

    def test_checkbox_empty_value_and_last_radio(self) -> None:
        """value="" is sent as empty; of several checked radios the last wins."""
        html = ('<form><input type="checkbox" name="a" value="" checked><input type="checkbox" name="b" checked>'
                '<input type="radio" name="r" value="1" checked><input type="radio" name="r" value="2" checked></form>')
        self.assertEqual(build_body(forms_of(html)[0], {}), {"a": "", "b": "on", "r": "2"})

    def test_named_buttons_are_known_but_not_sent(self) -> None:
        """A named submit button is settable and listed in the unknown-field error."""
        html = '<form><input name="x" value="1"><button name="action" value="save">S</button><input type="submit" name="go"></form>'
        form = forms_of(html)[0]
        self.assertEqual(build_body(form, {}), {"x": "1"})
        self.assertEqual(build_body(form, {"action": "save"}), {"x": "1", "action": "save"})
        with self.assertRaisesRegex(FormError, "action.*go"):
            build_body(form, {"nope": "1"})

    def test_empty_selector_matches_nothing(self) -> None:
        """form="" does not match a form that has no id."""
        with self.assertRaisesRegex(FormError, "no form matches"):
            choose_form(forms_of(DEFAULTS), "")

    def test_field_outside_form_with_form_attribute(self) -> None:
        """An input that names its form by id belongs to that form."""
        html = '<form id="f" action="/x/"><input name="in" value="1"></form><input form="f" name="out" value="2">'
        self.assertEqual(build_body(forms_of(html)[0], {}), {"in": "1", "out": "2"})

    def test_broken_html_is_tolerated(self) -> None:
        """Unclosed tags do not crash the parser."""
        form = forms_of('<form action="/x/"><input name="a" value="1"><div><select name="s"><option>z')[0]
        self.assertEqual(build_body(form, {}), {"a": "1", "s": "z"})

