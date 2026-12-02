import re

def pytest_make_parametrize_id(config, val, argname):

    if isinstance(val, bytes):
        s = val.decode('utf-8', errors='ignore')
        s = re.sub(r'[\s\:\{\}\"\'\*<>?|]', '_', s)
        return s[:50]
    return None
