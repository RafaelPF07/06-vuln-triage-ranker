"""Map PyPI distribution names to the top-level module names you `import`. PLUMBING.

`pip install PyYAML` gives you `import yaml`; `pip install Pillow` gives `import PIL`. The
reachability analysis sees import statements, the vulnerability database sees distribution
names, and this table bridges them. Getting it wrong silently turns a reachable vulnerability
into "not imported", so the table errs towards listing more names.

Sources of truth, in order:
  1. The installed distribution's metadata (top_level.txt or RECORD) if it is installed in the
     current environment -- only true when scanning the environment you run vulnrank in.
  2. The static table below (hand-maintained, extend it as the evaluation finds misses).
  3. Fallback: the normalised name with '-' replaced by '_'.
"""

from __future__ import annotations

from importlib import metadata

from vulnrank.models import normalise_name

KNOWN: dict[str, tuple[str, ...]] = {
    "pyyaml": ("yaml", "_yaml"),
    "pillow": ("PIL",),
    "beautifulsoup4": ("bs4",),
    "scikit-learn": ("sklearn",),
    "python-dateutil": ("dateutil",),
    "python-dotenv": ("dotenv",),
    "python-multipart": ("multipart", "python_multipart"),
    "pycryptodome": ("Crypto",),
    "pycryptodomex": ("Cryptodome",),
    "pyjwt": ("jwt",),
    "opencv-python": ("cv2",),
    "opencv-python-headless": ("cv2",),
    "protobuf": ("google.protobuf",),
    "msgpack-python": ("msgpack",),
    "pyopenssl": ("OpenSSL",),
    "attrs": ("attr", "attrs"),
    "setuptools": ("setuptools", "pkg_resources", "_distutils_hack"),
    "jinja2": ("jinja2",),
    "markupsafe": ("markupsafe",),
    "werkzeug": ("werkzeug",),
    "django": ("django",),
    "djangorestframework": ("rest_framework",),
    "pymysql": ("pymysql",),
    "psycopg2-binary": ("psycopg2",),
    "gitpython": ("git",),
    "pygments": ("pygments",),
    "lxml": ("lxml",),
    "paramiko": ("paramiko",),
    "twisted": ("twisted",),
    "tornado": ("tornado",),
    "aiohttp": ("aiohttp",),
    "urllib3": ("urllib3",),
    "requests": ("requests",),
    "certifi": ("certifi",),
    "idna": ("idna",),
    "cryptography": ("cryptography",),
    "mlflow": ("mlflow",),
    "langflow": ("langflow",),
    "ray": ("ray",),
    # Added before the evaluation, from general knowledge of these distributions' layouts.
    "ansible-core": ("ansible",),
    "apache-airflow": ("airflow",),
    "apache-superset": ("superset",),
    "azure-identity": ("azure.identity",),
    "brotlipy": ("brotli",),
    "django-allauth": ("allauth",),
    "django-cors-headers": ("corsheaders",),
    "django-debug-toolbar": ("debug_toolbar",),
    "django-filter": ("django_filters",),
    "django-rest-framework": ("rest_framework",),
    "djangorestframework-simplejwt": ("rest_framework_simplejwt",),
    "dnspython": ("dns",),
    "graphene-django": ("graphene_django",),
    "grpcio": ("grpc",),
    "ipython": ("IPython",),
    "llama-index-core": ("llama_index",),
    "markdown-it-py": ("markdown_it",),
    "mysqlclient": ("MySQLdb",),
    "pdfminer-six": ("pdfminer",),
    "psycopg2": ("psycopg2",),
    "py": ("py",),
    "pymdown-extensions": ("pymdownx",),
    "pymupdf": ("fitz", "pymupdf"),
    "pypdf2": ("PyPDF2",),
    "pysaml2": ("saml2",),
    "python-engineio": ("engineio",),
    "python-gnupg": ("gnupg",),
    "python-jose": ("jose",),
    "python-ldap": ("ldap",),
    "python-socketio": ("socketio",),
    "python3-saml": ("onelogin",),
    "pywin32": ("win32api", "win32con", "pythoncom"),
    "ruamel-yaml": ("ruamel.yaml",),
    "scikit-image": ("skimage",),
    "social-auth-app-django": ("social_django",),
    "social-auth-core": ("social_core",),
    "zope-interface": ("zope.interface",),
    # Added in the December 2026 review: the guess below was wrong for these.
    "azure-core": ("azure.core",),
    "azure-storage-blob": ("azure.storage.blob",),
    "discord-py": ("discord",),
    "faiss-cpu": ("faiss",),
    "flask-security-too": ("flask_security",),
    "fonttools": ("fontTools",),
    "google-auth": ("google.auth", "google.oauth2"),
    "google-cloud-storage": ("google.cloud.storage",),
    "graphql-core": ("graphql",),
    "kafka-python": ("kafka",),
    "llama-cpp-python": ("llama_cpp",),
    "mkdocs-material": ("material",),
    "opencv-contrib-python": ("cv2",),
    "opentelemetry-api": ("opentelemetry",),
    "pycrypto": ("Crypto",),
    "pymongo": ("pymongo", "bson", "gridfs"),
    "pynacl": ("nacl",),
    "pyrdfa3": ("pyRdfa",),
    "python-magic": ("magic",),
    "restrictedpython": ("RestrictedPython",),
    "snowflake-connector-python": ("snowflake.connector",),
    "tensorflow-cpu": ("tensorflow",),
    "tensorflow-gpu": ("tensorflow",),
    "vcrpy": ("vcr",),
    "websocket-client": ("websocket",),
}


def is_guess(dist: str) -> bool:
    """True if import_names_for falls back to the distribution's own name."""
    return normalise_name(dist) not in KNOWN


def _from_installed(dist: str) -> tuple[str, ...]:
    try:
        d = metadata.distribution(dist)
    except metadata.PackageNotFoundError:
        return ()
    top = d.read_text("top_level.txt")
    if top:
        return tuple(sorted({line.strip() for line in top.splitlines() if line.strip()}))
    names: set[str] = set()
    for f in d.files or []:
        parts = f.parts
        if len(parts) > 1 and not parts[0].endswith((".dist-info", ".data")) and parts[0] != "..":
            names.add(parts[0])
        elif len(parts) == 1 and parts[0].endswith(".py"):
            names.add(parts[0][:-3])
    return tuple(sorted(names))


def import_names_for(dist: str, use_installed: bool = False) -> tuple[str, ...]:
    key = normalise_name(dist)
    if use_installed and (found := _from_installed(key)):
        return found
    if key in KNOWN:
        return KNOWN[key]
    return (key.replace("-", "_"),)
