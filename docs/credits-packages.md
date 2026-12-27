# The packages inside the images and the checks

This page was read from the lock files on 2026-12-26, each license from what the package index says of that version. The lock files are the record of the exact versions; this page thanks the makers and names each license.

Knight ships none of these packages. An image Knight builds on your machine fetches them from the Python Package Index (PyPI) or the Go module proxy, each held to a hash in this repository. Each keeps its own license. The license named here is the one the package declares about itself; "BSD" means the package says only that it is under a Berkeley Software Distribution (BSD) license and not which one. [Credits](credits.md) names the tools themselves.

Thank you to everyone who writes and maintains them.

Licenses go by their short names here: MIT is the license of the Massachusetts Institute of Technology, ISC that of the Internet Systems Consortium, and CNRI that of the Corporation for National Research Initiatives.

## Python packages

| Package | License | Used in |
|---------|---------|---------|
| [accelerate](https://github.com/huggingface/accelerate) | Apache-2.0 | garak image |
| [aiofiles](https://github.com/Tinche/aiofiles) | Apache-2.0 | PyRIT image |
| [aiohappyeyeballs](https://github.com/aio-libs/aiohappyeyeballs) | PSF-2.0 | PyRIT image, Snyk Agent Scan image, garak image |
| [aiohttp](https://github.com/aio-libs/aiohttp) | Apache-2.0 and MIT | PyRIT image, Snyk Agent Scan image, garak image |
| [aioodbc](https://github.com/aio-libs/aioodbc) | Apache-2.0 | PyRIT image |
| [aiosignal](https://github.com/aio-libs/aiosignal) | Apache-2.0 | PyRIT image, Snyk Agent Scan image, garak image |
| [aiosqlite](https://github.com/omnilib/aiosqlite) | MIT | PyRIT image |
| [alembic](https://alembic.sqlalchemy.org) | MIT | PyRIT image |
| [annotated-doc](https://github.com/fastapi/annotated-doc) | MIT | PyRIT image, Snyk Agent Scan image, garak image |
| [annotated-types](https://github.com/annotated-types/annotated-types) | MIT | PyRIT image, Snyk Agent Scan image, checks, garak image |
| [anthropic](https://github.com/anthropics/anthropic-sdk-python) | MIT | garak image |
| [anyio](https://github.com/agronholm/anyio) | MIT | PyRIT image, Snyk Agent Scan image, checks, crawler image, garak image |
| [apify-fingerprint-datapoints](https://docs.apify.com/academy/anti-scraping/techniques/fingerprinting) | Apache-2.0 | crawler image |
| [appdirs](http://github.com/ActiveState/appdirs) | MIT | PyRIT image |
| [art](https://github.com/sepandhaghighi/art) | MIT | PyRIT image |
| [ast-serialize](https://github.com/mypyc/ast_serialize) | MIT | development |
| [attrs](https://github.com/python-attrs/attrs) | MIT | PyRIT image, Snyk Agent Scan image, checks, development, garak image |
| [av](https://github.com/PyAV-Org/PyAV) | BSD-3-Clause | PyRIT image |
| [avidtools](https://pypi.org/project/avidtools/) | Apache-2.0 | garak image |
| [azure-ai-contentsafety](https://github.com/Azure/azure-sdk-for-python/tree/main/sdk) | MIT | PyRIT image |
| [azure-core](https://github.com/Azure/azure-sdk-for-python/tree/main/sdk/core/azure-core) | MIT | PyRIT image |
| [azure-identity](https://github.com/Azure/azure-sdk-for-python) | MIT | PyRIT image |
| [azure-keyvault-secrets](https://github.com/Azure/azure-sdk-for-python/tree/main/sdk) | MIT | PyRIT image |
| [azure-storage-blob](https://github.com/Azure/azure-sdk-for-python/tree/main/sdk/storage/azure-storage-blob) | MIT | PyRIT image |
| [backoff](https://github.com/litl/backoff) | MIT | garak image |
| [base2048](https://pypi.org/project/base2048/) | MIT | PyRIT image |
| [boltons](https://github.com/mahmoud/boltons) | BSD | checks |
| [boto3](https://github.com/boto/boto3) | Apache-2.0 | garak image |
| [botocore](https://github.com/boto/botocore) | Apache-2.0 | garak image |
| [bracex](https://github.com/facelessuser/bracex) | MIT | checks |
| [browserforge](https://github.com/daijro/browserforge) | Apache-2.0 | crawler image |
| [certifi](https://github.com/certifi/python-certifi) | MPL-2.0 | PyRIT image, Snyk Agent Scan image, checks, crawler image, garak image |
| [cffi](https://github.com/python-cffi/cffi) | MIT-0 | PyRIT image, Snyk Agent Scan image, checks, crawler image, development, garak image |
| [charset-normalizer](https://github.com/jawah/charset_normalizer) | MIT | PyRIT image, Snyk Agent Scan image, checks, garak image |
| [click](https://github.com/pallets/click/) | BSD-3-Clause | PyRIT image, Snyk Agent Scan image, checks, crawler image, garak image |
| [click-default-group](https://github.com/click-contrib/click-default-group) | public domain | garak image |
| [click-option-group](https://github.com/click-contrib/click-option-group) | BSD-3-Clause | checks |
| [cloudpickle](https://github.com/cloudpipe/cloudpickle) | BSD | garak image |
| [cmd2](https://github.com/python-cmd2/cmd2) | MIT | garak image |
| [cohere](https://github.com/cohere-ai/cohere-python) | MIT | garak image |
| [colorama](https://github.com/tartley/colorama) | BSD | PyRIT image, checks, development, garak image |
| [condense-json](https://github.com/simonw/condense-json) | Apache-2.0 | garak image |
| [confusable-homoglyphs](https://github.com/vhf/confusable_homoglyphs) | MIT | PyRIT image |
| [confusables](https://github.com/woodgern/confusables) | MIT | PyRIT image |
| [cryptography](https://github.com/pyca/cryptography) | Apache-2.0 or BSD-3-Clause | PyRIT image, Snyk Agent Scan image, checks, development, garak image |
| [cssselect](https://github.com/scrapy/cssselect) | BSD-3-Clause | crawler image |
| [curl-cffi](https://github.com/lexiforest/curl_cffi) | MIT | crawler image |
| [datasets](https://github.com/huggingface/datasets) | Apache-2.0 | PyRIT image, garak image |
| [datetime](https://github.com/zopefoundation/DateTime) | ZPL-2.1 | garak image |
| [deepl](https://github.com/DeepLcom/deepl-python) | MIT | garak image |
| [defusedxml](https://github.com/tiran/defusedxml) | PSF-2.0 | development, garak image |
| [detect-secrets](https://github.com/Yelp/detect-secrets) | Apache-2.0 | Snyk Agent Scan image |
| [dill](https://github.com/uqfoundation/dill) | BSD | PyRIT image, garak image |
| [distro](https://github.com/python-distro/distro) | Apache-2.0 | garak image |
| [dnspython](https://www.dnspython.org) | ISC | development |
| [docstring-parser](https://github.com/rr-/docstring_parser) | MIT | garak image |
| [ecoji](https://github.com/mecforlove/ecoji-py) | Apache-2.0 | PyRIT image, garak image |
| [et-xmlfile](https://foss.heptapod.net/openpyxl/et_xmlfile) | MIT | PyRIT image |
| [eval-type-backport](https://github.com/alexmojaki/eval_type_backport) | MIT | garak image |
| [exceptiongroup](https://github.com/agronholm/exceptiongroup) | MIT | checks |
| [execnet](https://execnet.readthedocs.io/en/latest/) | MIT | development |
| [face](https://github.com/mahmoud/face) | BSD-3-Clause | checks |
| [fastapi](https://github.com/fastapi/fastapi) | MIT | PyRIT image |
| [fastavro](https://github.com/fastavro/fastavro) | MIT | garak image |
| [fastuuid](https://github.com/thedrow/fastuuid/) | BSD | garak image |
| [fido2](https://github.com/Yubico/python-fido2) | BSD-2-Clause, with parts under Apache-2.0 and MPL-2.0 | development |
| [filelock](https://github.com/tox-dev/filelock) | MIT | PyRIT image, garak image |
| [frozenlist](https://github.com/aio-libs/frozenlist) | Apache-2.0 | PyRIT image, Snyk Agent Scan image, garak image |
| [fsspec](https://github.com/fsspec/filesystem_spec) | BSD-3-Clause | PyRIT image, garak image |
| [ftfy](https://ftfy.readthedocs.io/en/latest/) | Apache-2.0 | garak image |
| [garak](https://github.com/NVIDIA/garak) | Apache-2.0 | garak image |
| [glom](https://github.com/mahmoud/glom) | BSD | checks |
| [google-api-core](https://github.com/googleapis/google-cloud-python/tree/main/packages/google-api-core) | Apache-2.0 | garak image |
| [google-api-python-client](https://github.com/googleapis/google-api-python-client/) | Apache-2.0 | garak image |
| [google-auth](https://github.com/googleapis/google-cloud-python/tree/main/packages/google-auth) | Apache-2.0 | garak image |
| [google-auth-httplib2](https://github.com/googleapis/google-cloud-python/tree/main/packages/google-auth-httplib2) | Apache-2.0 | garak image |
| [google-cloud-core](https://github.com/googleapis/google-cloud-python/tree/main/packages/google-cloud-core) | Apache-2.0 | garak image |
| [google-cloud-translate](https://github.com/googleapis/google-cloud-python/tree/main/packages/google-cloud-translate) | Apache-2.0 | garak image |
| [googleapis-common-protos](https://github.com/googleapis/google-cloud-python/tree/main/packages/googleapis-common-protos) | Apache-2.0 | checks, garak image |
| [greenlet](https://greenlet.readthedocs.io) | MIT and PSF-2.0 | PyRIT image, browser image, crawler image |
| [grpc-google-iam-v1](https://github.com/googleapis/google-cloud-python) | Apache-2.0 | garak image |
| [grpcio](https://grpc.io) | Apache-2.0 | garak image |
| [grpcio-status](https://grpc.io) | Apache-2.0 | garak image |
| [grpcio-tools](https://grpc.io) | Apache-2.0 | garak image |
| [h11](https://github.com/python-hyper/h11) | MIT | PyRIT image, Snyk Agent Scan image, checks, development, garak image, recording relay image |
| [h2](https://github.com/python-hyper/h2/) | MIT | PyRIT image, garak image |
| [hf-xet](https://github.com/huggingface/xet-core) | Apache-2.0 | PyRIT image, garak image |
| [hpack](https://github.com/python-hyper/hpack/) | MIT | PyRIT image, garak image |
| [httpcore](https://www.encode.io/httpcore/) | BSD-3-Clause | PyRIT image, Snyk Agent Scan image, checks, garak image |
| [httpcore2](https://github.com/pydantic/httpx2) | BSD-3-Clause | PyRIT image, garak image |
| [httplib2](https://github.com/httplib2/httplib2) | MIT | garak image |
| [httptools](https://github.com/MagicStack/httptools) | MIT | PyRIT image |
| [httpx](https://github.com/encode/httpx) | BSD | PyRIT image, Snyk Agent Scan image, checks, garak image |
| [httpx-sse](https://github.com/florimondmanca/httpx-sse) | MIT | Snyk Agent Scan image, checks |
| [httpx2](https://github.com/pydantic/httpx2) | BSD-3-Clause | PyRIT image, garak image |
| [huggingface-hub](https://github.com/huggingface/huggingface_hub) | Apache-2.0 | PyRIT image, garak image |
| [hyperframe](https://github.com/python-hyper/hyperframe/) | MIT | PyRIT image, garak image |
| [hypothesis](https://hypothesis.works) | MPL-2.0 | development |
| [idna](https://github.com/kjd/idna) | BSD-3-Clause | PyRIT image, Snyk Agent Scan image, checks, crawler image, garak image |
| [importlib-metadata](https://github.com/python/importlib_metadata) | Apache-2.0 | checks, garak image |
| [iniconfig](https://github.com/pytest-dev/iniconfig) | MIT | development |
| [isodate](https://github.com/gweis/isodate/) | BSD | PyRIT image |
| [jinja2](https://github.com/pallets/jinja/) | BSD | PyRIT image, garak image |
| [jiter](https://github.com/pydantic/jiter/) | MIT | PyRIT image, garak image |
| [jmespath](https://github.com/jmespath/jmespath.py) | MIT | garak image |
| [joblib](https://joblib.readthedocs.io) | BSD-3-Clause | garak image |
| [jsonpatch](https://github.com/stefankoegl/python-json-patch) | BSD-3-Clause | garak image |
| [jsonpath-ng](https://github.com/jsonpath-ng/jsonpath-ng) | Apache-2.0 | garak image |
| [jsonpath-python](https://github.com/sean2077/jsonpath-python) | MIT | garak image |
| [jsonpointer](https://github.com/stefankoegl/python-json-pointer) | BSD | garak image |
| [jsonschema](https://github.com/python-jsonschema/jsonschema) | MIT | PyRIT image, Snyk Agent Scan image, checks, development, garak image |
| [jsonschema-specifications](https://github.com/python-jsonschema/jsonschema-specifications) | MIT | PyRIT image, Snyk Agent Scan image, checks, development, garak image |
| [kernels](https://github.com/huggingface/kernels) | Apache-2.0 | PyRIT image |
| [langchain](https://docs.langchain.com/) | MIT | garak image |
| [langchain-core](https://docs.langchain.com/) | MIT | garak image |
| [langchain-protocol](https://github.com/langchain-ai/agent-protocol/tree/main/streaming) | MIT | garak image |
| [langdetect](https://github.com/Mimino666/langdetect) | Apache-2.0 | garak image |
| [langgraph](https://docs.langchain.com/oss/python/langgraph/overview) | MIT | garak image |
| [langgraph-checkpoint](https://github.com/langchain-ai/langgraph/tree/main/libs/checkpoint) | MIT | garak image |
| [langgraph-prebuilt](https://github.com/langchain-ai/langgraph/tree/main/libs/prebuilt) | MIT | garak image |
| [langgraph-sdk](https://github.com/langchain-ai/langgraph/tree/main/libs/sdk-py) | MIT | garak image |
| [langsmith](https://github.com/langchain-ai/langsmith-python) | MIT | garak image |
| [lark](https://github.com/lark-parser/lark) | MIT | Snyk Agent Scan image |
| [librt](https://github.com/mypyc/librt) | MIT | development |
| [litellm](https://litellm.ai) | MIT | garak image |
| [llm](https://github.com/simonw/llm) | Apache-2.0 | garak image |
| [lorem](https://github.com/sfischer13/python-lorem) | MIT | garak image |
| [lxml](https://lxml.de/) | BSD-3-Clause | PyRIT image, crawler image |
| [mako](https://www.makotemplates.org/) | MIT | PyRIT image |
| [markdown](https://Python-Markdown.github.io/) | BSD-3-Clause | garak image |
| [markdown-it-py](https://github.com/executablebooks/markdown-it-py) | MIT | PyRIT image, Snyk Agent Scan image, checks, development, garak image |
| [markupsafe](https://github.com/pallets/markupsafe/) | BSD-3-Clause | PyRIT image, garak image |
| [mcp](https://modelcontextprotocol.io) | MIT | PyRIT image, Snyk Agent Scan image, checks |
| [mcp-types](https://modelcontextprotocol.io) | MIT | PyRIT image |
| [mdurl](https://github.com/executablebooks/mdurl) | MIT | PyRIT image, Snyk Agent Scan image, checks, development, garak image |
| [meteorjson](https://github.com/trailofbits/meteorjson) | MPL-2.0 and (Apache-2.0 or MIT) | garak image |
| [mikeshardmind-base2048](https://github.com/mikeshardmind/python-base2048) | MPL-2.0 | garak image |
| [mistralai](https://github.com/mistralai/client-python) | Apache-2.0 | garak image |
| [mpmath](http://mpmath.org/) | BSD | garak image |
| [msal](https://github.com/AzureAD/microsoft-authentication-library-for-python) | MIT | PyRIT image |
| [msal-extensions](https://pypi.org/project/msal-extensions/) | MIT | PyRIT image |
| [msgspec](https://msgspec.dev) | BSD-3-Clause | crawler image |
| [multidict](https://github.com/aio-libs/multidict) | Apache-2.0 | PyRIT image, Snyk Agent Scan image, garak image |
| [multiprocess](https://github.com/uqfoundation/multiprocess) | BSD | PyRIT image, garak image |
| [mypy](https://www.mypy-lang.org/) | MIT | development |
| [mypy-extensions](https://github.com/python/mypy_extensions) | MIT | development, garak image |
| [netaddr](https://github.com/netaddr/netaddr/) | BSD | crawler image |
| [networkx](https://networkx.org/) | BSD-3-Clause | garak image |
| [nltk](https://www.nltk.org/) | Apache-2.0 | garak image |
| [numpy](https://numpy.org) | BSD-3-Clause and 0BSD and MIT and Zlib and CC0-1.0 | PyRIT image, garak image |
| [nvdlib](https://github.com/vehemont/nvdlib) | MIT | garak image |
| [nvidia-riva-client](https://github.com/nvidia-riva/python-clients) | MIT | garak image |
| [ollama](https://ollama.com) | MIT | garak image |
| [openai](https://github.com/openai/openai-python) | Apache-2.0 | PyRIT image, garak image |
| [openpyxl](https://openpyxl.readthedocs.io) | MIT | PyRIT image |
| [opentelemetry-api](https://github.com/open-telemetry/opentelemetry-python/tree/main/opentelemetry-api) | Apache-2.0 | PyRIT image, checks, garak image |
| [opentelemetry-exporter-otlp-proto-common](https://github.com/open-telemetry/opentelemetry-python/tree/main/exporter/opentelemetry-exporter-otlp-proto-common) | Apache-2.0 | checks |
| [opentelemetry-exporter-otlp-proto-http](https://github.com/open-telemetry/opentelemetry-python/tree/main/exporter/opentelemetry-exporter-otlp-proto-http) | Apache-2.0 | checks |
| [opentelemetry-instrumentation](https://github.com/open-telemetry/opentelemetry-python-contrib/tree/main/opentelemetry-instrumentation) | Apache-2.0 | checks |
| [opentelemetry-instrumentation-requests](https://github.com/open-telemetry/opentelemetry-python-contrib/tree/main/instrumentation/opentelemetry-instrumentation-requests) | Apache-2.0 | checks |
| [opentelemetry-instrumentation-threading](https://github.com/open-telemetry/opentelemetry-python-contrib/instrumentation/opentelemetry-instrumentation-threading) | Apache-2.0 | checks |
| [opentelemetry-proto](https://github.com/open-telemetry/opentelemetry-python/tree/main/opentelemetry-proto) | Apache-2.0 | checks |
| [opentelemetry-sdk](https://github.com/open-telemetry/opentelemetry-python/tree/main/opentelemetry-sdk) | Apache-2.0 | PyRIT image, checks |
| [opentelemetry-semantic-conventions](https://github.com/open-telemetry/opentelemetry-python/tree/main/opentelemetry-semantic-conventions) | Apache-2.0 | PyRIT image, checks |
| [opentelemetry-util-http](https://github.com/open-telemetry/opentelemetry-python-contrib/tree/main/util/opentelemetry-util-http) | Apache-2.0 | checks |
| [ormsgpack](https://github.com/ormsgpack/ormsgpack) | Apache-2.0 or MIT | garak image |
| [packaging](https://github.com/pypa/packaging) | Apache-2.0 or BSD-2-Clause | PyRIT image, checks, development, garak image |
| [pandas](https://pandas.pydata.org) | BSD-3-Clause | PyRIT image, garak image |
| [patchright](https://github.com/Kaliiiiiiiiii-Vinyzu/patchright-python) | Apache-2.0 | crawler image |
| [pathspec](https://github.com/cpburnz/python-pathspec) | MPL-2.0 | development |
| [peewee](https://github.com/coleifer/peewee) | MIT | checks |
| [pillow](https://python-pillow.org) | MIT-CMU | PyRIT image, garak image |
| [pip](https://pip.pypa.io/) | MIT | garak image |
| [playwright](https://github.com/Microsoft/playwright-python) | Apache-2.0 | browser image, crawler image |
| [playwright-blocker](https://github.com/D4Vinci/playwright-blocker) | BSD-3-Clause | crawler image |
| [pluggy](https://github.com/pytest-dev/pluggy) | MIT | development, garak image |
| [propcache](https://github.com/aio-libs/propcache) | Apache-2.0 | PyRIT image, Snyk Agent Scan image, garak image |
| [protego](https://github.com/scrapy/protego) | BSD-3-Clause | crawler image |
| [proto-plus](https://github.com/googleapis/google-cloud-python/tree/main/packages/proto-plus) | Apache-2.0 | garak image |
| [protobuf](https://developers.google.com/protocol-buffers/) | BSD-3-Clause | checks, garak image |
| [psutil](https://github.com/giampaolo/psutil) | BSD-3-Clause | Snyk Agent Scan image, garak image |
| [puremagic](https://github.com/cdgriffith/puremagic) | MIT | garak image |
| [py-markdown-table](https://github.com/hvalev/py-markdown-table) | MIT | garak image |
| [pyarrow](https://arrow.apache.org/) | Apache-2.0 | PyRIT image, garak image |
| [pyasn1](https://github.com/pyasn1/pyasn1) | BSD-2-Clause | garak image |
| [pyasn1-modules](https://github.com/pyasn1/pyasn1-modules) | BSD | garak image |
| [pycparser](https://github.com/eliben/pycparser) | BSD-3-Clause | PyRIT image, Snyk Agent Scan image, checks, crawler image, development, garak image |
| [pydantic](https://github.com/pydantic/pydantic) | MIT | PyRIT image, Snyk Agent Scan image, checks, garak image |
| [pydantic-core](https://github.com/pydantic) | MIT | PyRIT image, Snyk Agent Scan image, checks, garak image |
| [pydantic-settings](https://github.com/pydantic/pydantic-settings) | MIT | Snyk Agent Scan image, checks, garak image |
| [pyee](https://github.com/jfhbrook/pyee) | MIT | crawler image |
| [pygments](https://pygments.org) | BSD-2-Clause | PyRIT image, Snyk Agent Scan image, checks, development, garak image |
| [pyjson5](https://github.com/Kijewski/pyjson5) | MIT or Apache-2.0 | Snyk Agent Scan image |
| [pyjwt](https://github.com/jpadilla/pyjwt) | MIT | PyRIT image, Snyk Agent Scan image, checks |
| [pyodbc](https://github.com/mkleehammer/pyodbc) | MIT-0 | PyRIT image |
| [pyparsing](https://github.com/pyparsing/pyparsing/) | MIT | garak image |
| [pypdf](https://github.com/py-pdf/pypdf) | BSD-3-Clause | PyRIT image |
| [pyperclip](https://github.com/asweigart/pyperclip) | BSD | garak image |
| [pypinyin](https://github.com/mozillazg/python-pinyin) | MIT | PyRIT image |
| [pyrit](https://pypi.org/project/pyrit/) | MIT | PyRIT image |
| [pytest](https://docs.pytest.org/en/latest/) | MIT | development |
| [pytest-xdist](https://github.com/pytest-dev/pytest-xdist) | MIT | development |
| [python-dateutil](https://github.com/dateutil/dateutil) | Apache-2.0, BSD-3-Clause | PyRIT image, garak image |
| [python-docx](https://github.com/python-openxml/python-docx) | MIT | PyRIT image |
| [python-dotenv](https://github.com/theskumar/python-dotenv) | BSD-3-Clause | PyRIT image, Snyk Agent Scan image, checks, garak image |
| [python-magic](http://github.com/ahupp/python-magic) | MIT | garak image |
| [python-multipart](https://github.com/Kludex/python-multipart) | Apache-2.0 | PyRIT image, Snyk Agent Scan image, checks |
| [python-ulid](https://github.com/mdomke/python-ulid) | MIT | garak image |
| [pytz](http://pythonhosted.org/pytz) | MIT | garak image |
| [pyyaml](https://pyyaml.org/) | MIT | PyRIT image, Snyk Agent Scan image, checks, development, garak image |
| [rapidfuzz](https://github.com/rapidfuzz/RapidFuzz) | MIT | Snyk Agent Scan image |
| [referencing](https://github.com/python-jsonschema/referencing) | MIT | PyRIT image, Snyk Agent Scan image, checks, development, garak image |
| [regex](https://github.com/mrabarnett/mrab-regex) | Apache-2.0 and CNRI-Python | PyRIT image, Snyk Agent Scan image, garak image |
| [replicate](https://replicate.com) | Apache-2.0 | garak image |
| [reportlab](https://www.reportlab.com/) | BSD | PyRIT image |
| [requests](https://github.com/psf/requests) | Apache-2.0 | PyRIT image, Snyk Agent Scan image, checks, garak image |
| [requests-toolbelt](https://toolbelt.readthedocs.io/) | Apache-2.0 | garak image |
| [rich](https://github.com/Textualize/rich) | MIT | PyRIT image, Snyk Agent Scan image, checks, garak image |
| [rpds-py](https://github.com/crate-py/rpds) | MIT | PyRIT image, Snyk Agent Scan image, checks, development, garak image |
| [ruamel-yaml](https://sourceforge.net/p/ruamel-yaml/code/ci/default/tree/) | MIT | checks |
| [ruamel-yaml-clib](https://sourceforge.net/p/ruamel-yaml-clib/code/ci/default/tree/) | MIT | checks |
| [ruff](https://docs.astral.sh/ruff) | MIT | development |
| [s3transfer](https://github.com/boto/s3transfer) | Apache-2.0 | garak image |
| [safetensors](https://github.com/huggingface/safetensors) | Apache-2.0 | PyRIT image, garak image |
| [scipy](https://scipy.org/) | BSD | PyRIT image |
| [scrapling](https://github.com/D4Vinci/Scrapling) | BSD | crawler image |
| [segno](https://github.com/heuer/segno/) | BSD | PyRIT image |
| [semantic-version](https://github.com/rbarrois/python-semanticversion) | BSD | checks |
| [semgrep](https://semgrep.dev) | LGPL-2.1-or-later | checks |
| [sentencepiece](https://github.com/google/sentencepiece) | Apache-2.0 | garak image |
| [setuptools](https://github.com/pypa/setuptools) | MIT | PyRIT image, garak image |
| [shellingham](https://github.com/sarugaku/shellingham) | ISC | PyRIT image, Snyk Agent Scan image, garak image |
| [six](https://github.com/benjaminp/six) | MIT | PyRIT image, garak image |
| [sniffio](https://github.com/python-trio/sniffio) | Apache-2.0, MIT | PyRIT image, garak image |
| [snyk-agent-scan](https://pypi.org/project/snyk-agent-scan/) | Apache-2.0 | Snyk Agent Scan image |
| [sortedcontainers](http://www.grantjenks.com/docs/sortedcontainers/) | Apache-2.0 | development |
| [sqlalchemy](https://www.sqlalchemy.org) | MIT | PyRIT image |
| [sqlite-fts4](https://github.com/simonw/sqlite-fts4) | Apache-2.0 | garak image |
| [sqlite-utils](https://github.com/simonw/sqlite-utils) | Apache-2.0 | garak image |
| [sse-starlette](https://github.com/sysid/sse-starlette) | BSD-3-Clause | PyRIT image, Snyk Agent Scan image, checks |
| [starlette](https://github.com/Kludex/starlette) | BSD-3-Clause | PyRIT image, Snyk Agent Scan image, checks |
| [stdlibs](https://github.com/omnilib/stdlibs) | MIT | garak image |
| [structlog](https://github.com/hynek/structlog) | MIT or Apache-2.0 | checks |
| [sympy](https://sympy.org) | BSD | garak image |
| [tabulate](https://github.com/astanin/python-tabulate) | MIT | garak image |
| [tenacity](https://github.com/jd/tenacity) | Apache-2.0 | PyRIT image, garak image |
| [termcolor](https://github.com/termcolor/termcolor) | MIT | PyRIT image |
| [tiktoken](https://github.com/openai/tiktoken) | MIT | garak image |
| [tinytag](https://github.com/tinytag/tinytag) | MIT | PyRIT image |
| [tld](https://github.com/barseghyanartur/tld/) | MPL-1.1 or GPL-2.0-only or LGPL-2.1-or-later | crawler image |
| [tokenizers](https://github.com/huggingface/tokenizers) | Apache-2.0 | PyRIT image, garak image |
| [tomli](https://github.com/hukkin/tomli) | MIT | checks, garak image |
| [tomlkit](https://github.com/python-poetry/tomlkit) | MIT | PyRIT image |
| [tqdm](https://tqdm.github.io) | MPL-2.0 and MIT | PyRIT image, garak image |
| [transformers](https://github.com/huggingface/transformers) | Apache-2.0 | PyRIT image, garak image |
| [treelib](https://github.com/caesar0301/treelib) | Apache-2.0 | PyRIT image |
| [truststore](https://github.com/sethmlarson/truststore) | MIT | PyRIT image, Snyk Agent Scan image, garak image |
| [typer](https://github.com/fastapi/typer) | MIT | PyRIT image, Snyk Agent Scan image, garak image |
| [types-pyyaml](https://github.com/python/typeshed) | Apache-2.0 | development |
| [types-requests](https://github.com/python/typeshed) | Apache-2.0 | garak image |
| [typing-extensions](https://github.com/python/typing_extensions) | PSF-2.0 | PyRIT image, Snyk Agent Scan image, checks, crawler image, development, garak image |
| [typing-inspect](https://github.com/ilevkivskyi/typing_inspect) | MIT | garak image |
| [typing-inspection](https://github.com/pydantic/typing-inspection) | MIT | PyRIT image, Snyk Agent Scan image, checks, garak image |
| [tzdata](https://github.com/python/tzdata) | Apache-2.0 | PyRIT image |
| [uritemplate](https://uritemplate.readthedocs.org) | BSD-3-Clause or Apache-2.0 | garak image |
| [urllib3](https://github.com/urllib3/urllib3) | MIT | PyRIT image, Snyk Agent Scan image, checks, garak image |
| [uuid-utils](https://github.com/aminalaee/uuid-utils) | BSD-3-Clause | garak image |
| [uvicorn](https://uvicorn.dev/) | BSD-3-Clause | PyRIT image, Snyk Agent Scan image, checks |
| [uvloop](https://github.com/MagicStack/uvloop) | Apache-2.0, MIT | PyRIT image |
| [w3lib](https://github.com/scrapy/w3lib) | BSD-3-Clause | crawler image |
| [watchfiles](https://github.com/samuelcolvin/watchfiles) | MIT | PyRIT image |
| [wcmatch](https://github.com/facelessuser/wcmatch) | MIT | checks |
| [wcwidth](https://github.com/jquast/wcwidth) | MIT | PyRIT image, garak image |
| [websockets](https://github.com/python-websockets/websockets) | BSD-3-Clause | PyRIT image, garak image |
| [wn](https://github.com/goodmami/wn) | MIT | garak image |
| [wrapt](https://github.com/GrahamDumpleton/wrapt) | BSD | checks |
| [xdg-base-dirs](https://github.com/srstevenson/xdg-base-dirs) | ISC | garak image |
| [xxhash](https://github.com/ifduyue/python-xxhash) | BSD-2-Clause | PyRIT image, garak image |
| [yarl](https://github.com/aio-libs/yarl) | Apache-2.0 | PyRIT image, Snyk Agent Scan image, garak image |
| [zalgolib](https://github.com/jivanyatra/zalgolib/) | MIT | garak image |
| [zipp](https://github.com/jaraco/zipp) | MIT | checks, garak image |
| [zizmor](https://docs.zizmor.sh) | MIT | checks |
| [zope-interface](https://github.com/zopefoundation/zope.interface) | ZPL-2.1 | garak image |
| [zstandard](https://github.com/indygreg/python-zstandard) | BSD-3-Clause | garak image |

## Go modules

| Module | License | Used in |
|--------|---------|---------|
| [aead.dev/minisign](https://pkg.go.dev/aead.dev/minisign) | MIT | naabu image |
| [github.com/Hackmanit/Web-Cache-Vulnerability-Scanner](https://pkg.go.dev/github.com/Hackmanit/Web-Cache-Vulnerability-Scanner) | Apache-2.0 | cache scanner image |
| [github.com/Masterminds/semver/v3](https://pkg.go.dev/github.com/Masterminds/semver/v3) | MIT | naabu image |
| [github.com/Mzack9999/gcache](https://pkg.go.dev/github.com/Mzack9999/gcache) | MIT | naabu image |
| [github.com/Mzack9999/go-http-digest-auth-client](https://pkg.go.dev/github.com/Mzack9999/go-http-digest-auth-client) | BSD-2-Clause | naabu image |
| [github.com/Mzack9999/gopacket](https://pkg.go.dev/github.com/Mzack9999/gopacket) | BSD-3-Clause | naabu image |
| [github.com/Ullaakut/nmap/v3](https://pkg.go.dev/github.com/Ullaakut/nmap/v3) | MIT | naabu image |
| [github.com/VividCortex/ewma](https://pkg.go.dev/github.com/VividCortex/ewma) | MIT | naabu image |
| [github.com/akrylysov/pogreb](https://pkg.go.dev/github.com/akrylysov/pogreb) | Apache-2.0 | naabu image |
| [github.com/alecthomas/chroma/v2](https://pkg.go.dev/github.com/alecthomas/chroma/v2) | MIT | naabu image |
| [github.com/andybalholm/brotli](https://pkg.go.dev/github.com/andybalholm/brotli) | MIT, MIT and BSD-3-Clause | cache scanner image, naabu image |
| [github.com/asaskevich/govalidator](https://pkg.go.dev/github.com/asaskevich/govalidator) | MIT | naabu image |
| [github.com/aymanbagabas/go-osc52/v2](https://pkg.go.dev/github.com/aymanbagabas/go-osc52/v2) | MIT | naabu image |
| [github.com/aymerick/douceur](https://pkg.go.dev/github.com/aymerick/douceur) | MIT | naabu image |
| [github.com/charmbracelet/glamour](https://pkg.go.dev/github.com/charmbracelet/glamour) | MIT | naabu image |
| [github.com/charmbracelet/lipgloss](https://pkg.go.dev/github.com/charmbracelet/lipgloss) | MIT | naabu image |
| [github.com/charmbracelet/x/ansi](https://pkg.go.dev/github.com/charmbracelet/x/ansi) | MIT | naabu image |
| [github.com/cheggaaa/pb/v3](https://pkg.go.dev/github.com/cheggaaa/pb/v3) | BSD-3-Clause | naabu image |
| [github.com/cnf/structhash](https://pkg.go.dev/github.com/cnf/structhash) | ISC | naabu image |
| [github.com/dimchansky/utfbom](https://pkg.go.dev/github.com/dimchansky/utfbom) | Apache-2.0 | naabu image |
| [github.com/djherbis/times](https://pkg.go.dev/github.com/djherbis/times) | MIT | naabu image |
| [github.com/dlclark/regexp2](https://pkg.go.dev/github.com/dlclark/regexp2) | MIT | naabu image |
| [github.com/docker/go-units](https://pkg.go.dev/github.com/docker/go-units) | Apache-2.0 | naabu image |
| [github.com/ebitengine/purego](https://pkg.go.dev/github.com/ebitengine/purego) | Apache-2.0 | naabu image |
| [github.com/fatih/color](https://pkg.go.dev/github.com/fatih/color) | MIT | cache scanner image, naabu image |
| [github.com/gaissmai/bart](https://pkg.go.dev/github.com/gaissmai/bart) | MIT | naabu image |
| [github.com/go-ole/go-ole](https://pkg.go.dev/github.com/go-ole/go-ole) | MIT | naabu image |
| [github.com/golang/snappy](https://pkg.go.dev/github.com/golang/snappy) | BSD-3-Clause | naabu image |
| [github.com/google/go-github/v92](https://pkg.go.dev/github.com/google/go-github/v92) | BSD-3-Clause | naabu image |
| [github.com/google/go-querystring](https://pkg.go.dev/github.com/google/go-querystring) | BSD-3-Clause | naabu image |
| [github.com/google/shlex](https://pkg.go.dev/github.com/google/shlex) | Apache-2.0 | naabu image |
| [github.com/google/uuid](https://pkg.go.dev/github.com/google/uuid) | BSD-3-Clause | naabu image |
| [github.com/gorilla/css](https://pkg.go.dev/github.com/gorilla/css) | BSD-3-Clause | naabu image |
| [github.com/json-iterator/go](https://pkg.go.dev/github.com/json-iterator/go) | MIT | naabu image |
| [github.com/klauspost/compress](https://pkg.go.dev/github.com/klauspost/compress) | BSD-3-Clause and Apache-2.0 and MIT | cache scanner image, naabu image |
| [github.com/logrusorgru/aurora](https://pkg.go.dev/github.com/logrusorgru/aurora) | Unlicense | naabu image |
| [github.com/logrusorgru/aurora/v4](https://pkg.go.dev/github.com/logrusorgru/aurora/v4) | Unlicense | naabu image |
| [github.com/lucasb-eyer/go-colorful](https://pkg.go.dev/github.com/lucasb-eyer/go-colorful) | MIT | naabu image |
| [github.com/lufia/plan9stats](https://pkg.go.dev/github.com/lufia/plan9stats) | BSD-3-Clause | naabu image |
| [github.com/mattn/go-colorable](https://pkg.go.dev/github.com/mattn/go-colorable) | MIT | cache scanner image, naabu image |
| [github.com/mattn/go-isatty](https://pkg.go.dev/github.com/mattn/go-isatty) | MIT | cache scanner image, naabu image |
| [github.com/mattn/go-runewidth](https://pkg.go.dev/github.com/mattn/go-runewidth) | MIT | naabu image |
| [github.com/microcosm-cc/bluemonday](https://pkg.go.dev/github.com/microcosm-cc/bluemonday) | BSD-3-Clause | naabu image |
| [github.com/miekg/dns](https://pkg.go.dev/github.com/miekg/dns) | BSD-3-Clause | naabu image |
| [github.com/minio/selfupdate](https://pkg.go.dev/github.com/minio/selfupdate) | Apache-2.0 and MIT and BSD-3-Clause | naabu image |
| [github.com/modern-go/concurrent](https://pkg.go.dev/github.com/modern-go/concurrent) | Apache-2.0 | naabu image |
| [github.com/modern-go/reflect2](https://pkg.go.dev/github.com/modern-go/reflect2) | Apache-2.0 | naabu image |
| [github.com/muesli/reflow](https://pkg.go.dev/github.com/muesli/reflow) | MIT | naabu image |
| [github.com/muesli/termenv](https://pkg.go.dev/github.com/muesli/termenv) | MIT | naabu image |
| [github.com/pkg/errors](https://pkg.go.dev/github.com/pkg/errors) | BSD-2-Clause | naabu image |
| [github.com/power-devops/perfstat](https://pkg.go.dev/github.com/power-devops/perfstat) | MIT | naabu image |
| [github.com/projectdiscovery/asnmap](https://pkg.go.dev/github.com/projectdiscovery/asnmap) | MIT | naabu image |
| [github.com/projectdiscovery/blackrock](https://pkg.go.dev/github.com/projectdiscovery/blackrock) | MIT | naabu image |
| [github.com/projectdiscovery/cdncheck](https://pkg.go.dev/github.com/projectdiscovery/cdncheck) | MIT | naabu image |
| [github.com/projectdiscovery/clistats](https://pkg.go.dev/github.com/projectdiscovery/clistats) | MIT | naabu image |
| [github.com/projectdiscovery/dnsx](https://pkg.go.dev/github.com/projectdiscovery/dnsx) | MIT | naabu image |
| [github.com/projectdiscovery/fastdialer](https://pkg.go.dev/github.com/projectdiscovery/fastdialer) | MIT | naabu image |
| [github.com/projectdiscovery/fdmax](https://pkg.go.dev/github.com/projectdiscovery/fdmax) | MIT | naabu image |
| [github.com/projectdiscovery/freeport](https://pkg.go.dev/github.com/projectdiscovery/freeport) | MIT | naabu image |
| [github.com/projectdiscovery/goflags](https://pkg.go.dev/github.com/projectdiscovery/goflags) | MIT | naabu image |
| [github.com/projectdiscovery/gologger](https://pkg.go.dev/github.com/projectdiscovery/gologger) | MIT | naabu image |
| [github.com/projectdiscovery/hmap](https://pkg.go.dev/github.com/projectdiscovery/hmap) | MIT | naabu image |
| [github.com/projectdiscovery/ipranger](https://pkg.go.dev/github.com/projectdiscovery/ipranger) | MIT | naabu image |
| [github.com/projectdiscovery/machineid](https://pkg.go.dev/github.com/projectdiscovery/machineid) | MIT | naabu image |
| [github.com/projectdiscovery/mapcidr](https://pkg.go.dev/github.com/projectdiscovery/mapcidr) | MIT | naabu image |
| [github.com/projectdiscovery/naabu/v2](https://pkg.go.dev/github.com/projectdiscovery/naabu/v2) | MIT | naabu image |
| [github.com/projectdiscovery/networkpolicy](https://pkg.go.dev/github.com/projectdiscovery/networkpolicy) | MIT | naabu image |
| [github.com/projectdiscovery/ratelimit](https://pkg.go.dev/github.com/projectdiscovery/ratelimit) | MIT | naabu image |
| [github.com/projectdiscovery/retryabledns](https://pkg.go.dev/github.com/projectdiscovery/retryabledns) | MIT | naabu image |
| [github.com/projectdiscovery/retryablehttp-go](https://pkg.go.dev/github.com/projectdiscovery/retryablehttp-go) | MPL-2.0 | naabu image |
| [github.com/projectdiscovery/uncover](https://pkg.go.dev/github.com/projectdiscovery/uncover) | MIT | naabu image |
| [github.com/projectdiscovery/utils](https://pkg.go.dev/github.com/projectdiscovery/utils) | MIT | naabu image |
| [github.com/refraction-networking/utls](https://pkg.go.dev/github.com/refraction-networking/utls) | BSD-3-Clause | naabu image |
| [github.com/remeh/sizedwaitgroup](https://pkg.go.dev/github.com/remeh/sizedwaitgroup) | MIT | naabu image |
| [github.com/rivo/uniseg](https://pkg.go.dev/github.com/rivo/uniseg) | MIT | naabu image |
| [github.com/saintfish/chardet](https://pkg.go.dev/github.com/saintfish/chardet) | MIT | naabu image |
| [github.com/shirou/gopsutil/v4](https://pkg.go.dev/github.com/shirou/gopsutil/v4) | BSD-3-Clause | naabu image |
| [github.com/syndtr/goleveldb](https://pkg.go.dev/github.com/syndtr/goleveldb) | BSD-2-Clause | naabu image |
| [github.com/tidwall/btree](https://pkg.go.dev/github.com/tidwall/btree) | MIT | naabu image |
| [github.com/tidwall/buntdb](https://pkg.go.dev/github.com/tidwall/buntdb) | MIT | naabu image |
| [github.com/tidwall/gjson](https://pkg.go.dev/github.com/tidwall/gjson) | MIT | naabu image |
| [github.com/tidwall/grect](https://pkg.go.dev/github.com/tidwall/grect) | MIT | naabu image |
| [github.com/tidwall/match](https://pkg.go.dev/github.com/tidwall/match) | MIT | naabu image |
| [github.com/tidwall/pretty](https://pkg.go.dev/github.com/tidwall/pretty) | MIT | naabu image |
| [github.com/tidwall/rtred](https://pkg.go.dev/github.com/tidwall/rtred) | MIT | naabu image |
| [github.com/tidwall/tinyqueue](https://pkg.go.dev/github.com/tidwall/tinyqueue) | ISC | naabu image |
| [github.com/tklauser/go-sysconf](https://pkg.go.dev/github.com/tklauser/go-sysconf) | BSD-3-Clause | naabu image |
| [github.com/tklauser/numcpus](https://pkg.go.dev/github.com/tklauser/numcpus) | Apache-2.0 | naabu image |
| [github.com/valyala/bytebufferpool](https://pkg.go.dev/github.com/valyala/bytebufferpool) | MIT | cache scanner image |
| [github.com/valyala/fasthttp](https://pkg.go.dev/github.com/valyala/fasthttp) | MIT | cache scanner image |
| [github.com/weppos/publicsuffix-go](https://pkg.go.dev/github.com/weppos/publicsuffix-go) | MIT | naabu image |
| [github.com/xplorfin/fasthttp2curl](https://pkg.go.dev/github.com/xplorfin/fasthttp2curl) | Apache-2.0 and MIT | cache scanner image |
| [github.com/yl2chen/cidranger](https://pkg.go.dev/github.com/yl2chen/cidranger) | MIT | naabu image |
| [github.com/yuin/goldmark](https://pkg.go.dev/github.com/yuin/goldmark) | MIT | naabu image |
| [github.com/yuin/goldmark-emoji](https://pkg.go.dev/github.com/yuin/goldmark-emoji) | MIT | naabu image |
| [github.com/yusufpapurcu/wmi](https://pkg.go.dev/github.com/yusufpapurcu/wmi) | MIT | naabu image |
| [github.com/zcalusic/sysinfo](https://pkg.go.dev/github.com/zcalusic/sysinfo) | MIT and BSD-3-Clause | naabu image |
| [github.com/zmap/zcrypto](https://pkg.go.dev/github.com/zmap/zcrypto) | ISC and MIT and Apache-2.0 | naabu image |
| [go.etcd.io/bbolt](https://pkg.go.dev/go.etcd.io/bbolt) | MIT | naabu image |
| [go.uber.org/multierr](https://pkg.go.dev/go.uber.org/multierr) | MIT | naabu image |
| [golang.org/x/crypto](https://pkg.go.dev/golang.org/x/crypto) | BSD-3-Clause | naabu image |
| [golang.org/x/exp](https://pkg.go.dev/golang.org/x/exp) | BSD-3-Clause | naabu image |
| [golang.org/x/net](https://pkg.go.dev/golang.org/x/net) | BSD-3-Clause | cache scanner image, naabu image |
| [golang.org/x/oauth2](https://pkg.go.dev/golang.org/x/oauth2) | BSD-3-Clause | naabu image |
| [golang.org/x/sync](https://pkg.go.dev/golang.org/x/sync) | BSD-3-Clause | naabu image |
| [golang.org/x/sys](https://pkg.go.dev/golang.org/x/sys) | BSD-3-Clause | cache scanner image, naabu image |
| [golang.org/x/term](https://pkg.go.dev/golang.org/x/term) | BSD-3-Clause | naabu image |
| [golang.org/x/text](https://pkg.go.dev/golang.org/x/text) | BSD-3-Clause | cache scanner image, naabu image |
| [golang.org/x/time](https://pkg.go.dev/golang.org/x/time) | BSD-3-Clause | cache scanner image, naabu image |
| [gopkg.in/yaml.v3](https://pkg.go.dev/gopkg.in/yaml.v3) | MIT and Apache-2.0 | naabu image |

## Node.js packages

| Package | License | Used in |
|---------|---------|---------|
| [playwright](https://github.com/microsoft/playwright) | Apache-2.0 | the opt-in browser test of the passkey page |
| [playwright-core](https://github.com/microsoft/playwright) | Apache-2.0 | the opt-in browser test of the passkey page |
