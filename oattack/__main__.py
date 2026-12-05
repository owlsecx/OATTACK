from .common import *  # noqa: F401,F403
from .ui import *  # noqa: F401,F403
from .net import *  # noqa: F401,F403
from .recon import *  # noqa: F401,F403
from .vuln import *  # noqa: F401,F403
from .password import *  # noqa: F401,F403
from .fingerprint import *  # noqa: F401,F403
from .sslcheck import *  # noqa: F401,F403
from .report import *  # noqa: F401,F403
from .cli import *  # noqa: F401,F403




if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print(color("\n\n  [✔] OATTACK stopped by user. — owlsec.org\n", C.YELLOW))
    except Exception as e:
        print(color("  [✘] Error: " + str(e), C.RED))
        sys.exit(1)
