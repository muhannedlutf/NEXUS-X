import json
from cyberhide import core, external_tools

print('NEXUS-X V9')
print(json.dumps(core.platform_info(), indent=2))
print('\nEXTERNAL TOOLCHAIN')
print(json.dumps(external_tools.detailed_status(), indent=2, ensure_ascii=False))
