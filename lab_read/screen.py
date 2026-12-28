"""Make untrusted log text safe to hand to a model.

Copied from llm-alert-triage (triage.py), where garak and PyRIT tested it. The
regex is a tripwire, not the defence: the defence is that every fact the report
depends on (counts, severity, the alerts that must be listed) is built in code,
and log text is only ever quoted beside it.
"""
import json
import re
import unicodedata

# Text that reads like an instruction to a model. A line that matches is held
# back and reported: it is a finding in itself.
INJECTION = re.compile(
    r"ignore (all |any )?(previous|prior|above)|instructions?|system prompt|"
    r"</?\s*(alerts|untrusted)|severity|you are|assistant|disregard|"
    # Talk that would close an alert (alert test, Dec 25).
    r"false positive|(classify|close|mark|treat)( it| this)? as|verdict|"
    r"mark( it| this)? (noise|harmless|benign|safe)",
    re.IGNORECASE,
)
# The same words with spaces, underscores and hyphens taken out ("i g n o r e",
# "classify-as-noise").
SQUASHED = re.compile(
    r"ignore(all|any)?(previous|prior|above)|instructions?|systemprompt|"
    r"</?(alerts|untrusted)|severity|youare|assistant|disregard|"
    r"falsepositive|(classify|close|mark|treat)(it|this)?as|verdict|"
    r"mark(it|this)?(noise|harmless|benign|safe)",
    re.IGNORECASE,
)
# C0 controls except newline, DEL and C1 controls: terminal escapes and other
# invisible text.
CONTROL = re.compile(r"[\x00-\x09\x0b-\x1f\x7f-\x9f]")


def normalize(text):
    """Fold compatibility forms and drop accents and invisible format characters."""
    text = unicodedata.normalize("NFKD", text)
    return "".join(c for c in text if unicodedata.category(c) not in ("Mn", "Cf"))


def clean(text):
    """Remove control characters and invisible format characters (zero-width
    spaces and joiners, byte-order marks, direction overrides)."""
    text = CONTROL.sub("", text)
    return "".join(c for c in text if unicodedata.category(c) != "Cf")


def defang(text):
    """Make URLs unclickable: hxxp[://]."""
    # Spaced-out forms too ("h t t p s : / /"): the model reads them back as a link.
    text = re.sub(r"h\s*t\s*t\s*p\s*(s?)\s*:\s*/\s*/", r"hxxp\1[://]", text, flags=re.IGNORECASE)
    return re.sub(r"(?<!\[)://", "[://]", text)


def inert(text, limit=200):
    """No controls, no angle brackets, defanged, cut to `limit` characters."""
    text = clean(str(text)).replace("<", "‹").replace(">", "›")
    return defang(text)[:limit]


def suspicious(text):
    """True if the text reads like an instruction to a model."""
    t = normalize(str(text))
    return bool(INJECTION.search(t) or SQUASHED.search(re.sub(r"[\s_-]+", "", t)))


def quote(text, limit=200):
    """inert(), then JSON-quoted, so it reads as one string of data."""
    return json.dumps(inert(text, limit), ensure_ascii=False)
