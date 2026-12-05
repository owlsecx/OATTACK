from .common import *  # noqa: F401,F403
from .ui import ok




# ═══════════════════════════════════════════════════════════════
#   REPORT EXPORT
# ═══════════════════════════════════════════════════════════════

def export_report(data, label="report", path=None):
    ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    out = path or ("oattack_" + label + "_" + ts + ".json")
    with open(out, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False, default=str)
    ok("Report saved: " + out)
