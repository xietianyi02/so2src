"""Select lazy PLT linkage for a specific imported declaration in Clang 10 IR."""

from pathlib import Path
import re

p = Path("frontend.ll")
text = p.read_text()
decl = re.search(r"^declare [^\n]*@_ZNSolsEm\([^\n]*?\) #(\d+)[^\n]*", text, re.M)
if not decl:
    raise ValueError("expected libstdc++ insertion declaration")
old = decl.group(1)
group = re.search(r"^attributes #" + old + r" = \{([^\n]+)\}", text, re.M)
assert "nonlazybind" in group[1]
new = max(map(int, re.findall(r"^attributes #(\d+) =", text, re.M))) + 1
text = (
    text[: decl.start()]
    + decl[0].replace("#" + old, "#" + str(new))
    + text[decl.end() :]
)
p.write_text(
    text
    + "\nattributes #"
    + str(new)
    + " = {"
    + group[1].replace("nonlazybind", "")
    + "}\n"
)
