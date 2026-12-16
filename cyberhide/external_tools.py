from __future__ import annotations

import json
import os
import platform
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

TOOLS = (
    'exiftool', 'ffmpeg', 'ffprobe', 'steghide',
    'binwalk', 'foremost', 'zsteg', 'strings', 'file'
)

# Native Windows tools. Linux-only forensic utilities are handled through WSL.
NATIVE_TOOLS = {'exiftool', 'ffmpeg', 'ffprobe', 'steghide'}
WSL_TOOLS = {'binwalk', 'foremost', 'zsteg', 'strings', 'file'}
DEFAULT_WSL_DISTRO = os.environ.get('NEXUS_X_WSL_DISTRO', os.environ.get('CYBERHIDE_WSL_DISTRO', 'Debian'))


def wsl_distros() -> List[str]:
    if not wsl_available():
        return []
    try:
        cp = subprocess.run(['wsl.exe', '-l', '-q'], capture_output=True, text=True, timeout=8, encoding='utf-8', errors='replace')
        raw = (cp.stdout or '').replace('\x00', '')
        return [x.strip() for x in raw.splitlines() if x.strip()]
    except Exception:
        return []


def selected_wsl_distro() -> str:
    distros = wsl_distros()
    if DEFAULT_WSL_DISTRO in distros:
        return DEFAULT_WSL_DISTRO
    for preferred in ('Debian', 'Ubuntu', 'Ubuntu-24.04', 'Ubuntu-22.04'):
        if preferred in distros:
            return preferred
    return distros[0] if distros else DEFAULT_WSL_DISTRO


def _project_tools_dir() -> Path:
    return Path(__file__).resolve().parent.parent / 'tools'


def _windows_candidates(name: str) -> List[Path]:
    candidates: List[Path] = []
    root = _project_tools_dir()
    for p in (root / name, root / f'{name}.exe', root / 'bin' / name, root / 'bin' / f'{name}.exe'):
        candidates.append(p)
    if name == 'ffprobe':
        candidates += [root / 'ffmpeg' / 'bin' / 'ffprobe.exe']
    if name == 'ffmpeg':
        candidates += [root / 'ffmpeg' / 'bin' / 'ffmpeg.exe']
    if name == 'steghide':
        candidates += [root / 'steghide' / 'steghide.exe']
    if name == 'exiftool':
        candidates += [root / 'exiftool' / 'exiftool.exe']
    return candidates


def native_tool(name: str) -> Optional[str]:
    for p in _windows_candidates(name):
        if p.is_file():
            return str(p)
    return shutil.which(name) or shutil.which(name + '.exe')


def wsl_available() -> bool:
    return platform.system() == 'Windows' and shutil.which('wsl.exe') is not None


def wsl_tool_available(name: str) -> bool:
    if not wsl_available():
        return False
    try:
        cp = subprocess.run(
            ['wsl.exe', '-d', selected_wsl_distro(), '--', 'bash', '-lc', f'command -v {name}'],
            capture_output=True, text=True, timeout=8,
            encoding='utf-8', errors='replace'
        )
        return cp.returncode == 0 and bool(cp.stdout.strip())
    except Exception:
        return False


def resolve(name: str) -> Dict[str, Any]:
    name = name.lower()
    n = native_tool(name)
    if n:
        return {'name': name, 'installed': True, 'backend': 'native', 'path': n}
    if name in WSL_TOOLS and wsl_tool_available(name):
        return {'name': name, 'installed': True, 'backend': 'wsl', 'path': f'WSL:{selected_wsl_distro()}:{name}'}
    return {'name': name, 'installed': False, 'backend': None, 'path': None}


def status() -> Dict[str, Dict[str, Any]]:
    return {name: resolve(name) for name in TOOLS}


def find_tool(name: str) -> Optional[str]:
    """Compatibility helper. Returns a native executable or a WSL marker."""
    r = resolve(name)
    return r['path']


def _windows_to_wsl(path: Path) -> str:
    # WSL's wslpath is the authoritative conversion for Windows paths.
    if platform.system() != 'Windows':
        return str(path)
    cp = subprocess.run(
        ['wsl.exe', '-d', selected_wsl_distro(), '--', 'wslpath', '-a', str(path)],
        capture_output=True, text=True, timeout=10,
        encoding='utf-8', errors='replace'
    )
    if cp.returncode:
        raise RuntimeError(cp.stderr.strip() or f'Unable to convert path for WSL: {path}')
    return cp.stdout.strip()


def _quote_bash(s: str) -> str:
    # Single-quote safe shell escaping for WSL bash -lc.
    return "'" + str(s).replace("'", "'\\''") + "'"


def run(name: str, args: Sequence[str] = (), target: Optional[Path] = None,
        timeout: int = 120, cwd: Optional[Path] = None, target_position: str = 'append') -> Dict[str, Any]:
    """Run one forensic external tool safely and return structured output.

    The function never enables extraction/evasion behavior implicitly. Callers must
    explicitly request any output directory or extraction operation.
    """
    r = resolve(name)
    if not r['installed']:
        raise FileNotFoundError(f'External tool not installed: {name}')

    args = [str(x) for x in args]
    if r['backend'] == 'native':
        if target is not None and target_position == 'input':
            cmd = [r['path'], '-i', str(target), *args]
        else:
            cmd = [r['path'], *args]
        if target is not None and target_position == 'append':
            cmd.append(str(target))
        elif target is not None and target_position not in ('append','input'):
            raise ValueError(f'Unsupported target_position: {target_position}')
        cp = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                            cwd=str(cwd) if cwd else None, encoding='utf-8', errors='replace')
    else:
        if target is not None:
            target_arg = _quote_bash(_windows_to_wsl(Path(target)))
        else:
            target_arg = ''
        arg_text = ' '.join(_quote_bash(a) for a in args)
        if target_arg and target_position == 'append':
            command = f'{name} {arg_text} {target_arg}'.strip()
        elif target_arg and target_position == 'input':
            command = f'{name} -i {target_arg} {arg_text}'.strip()
        else:
            command = f'{name} {arg_text}'.strip()
        cmd = ['wsl.exe', '-d', selected_wsl_distro(), '--', 'bash', '-lc', command]
        cp = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                            encoding='utf-8', errors='replace')

    return {
        'tool': name,
        'backend': r['backend'],
        'path': r['path'],
        'returncode': cp.returncode,
        'stdout': cp.stdout,
        'stderr': cp.stderr,
        'ok': cp.returncode == 0,
    }


def _version(name: str) -> Optional[str]:
    try:
        r = resolve(name)
        if not r['installed']:
            return None
        if name in ('ffmpeg', 'ffprobe'):
            out = run(name, ['-version'], timeout=10)
        elif name == 'exiftool':
            out = run(name, ['-ver'], timeout=10)
        elif name == 'steghide':
            out = run(name, ['--version'], timeout=10)
        elif name == 'zsteg':
            out = run(name, ['--version'], timeout=10)
        else:
            out = run(name, ['--version'], timeout=10)
        text = (out['stdout'] or out['stderr']).strip().splitlines()
        return text[0] if text else None
    except Exception:
        return None


def detailed_status() -> Dict[str, Dict[str, Any]]:
    result = status()
    for name, item in result.items():
        item['version'] = _version(name) if item['installed'] else None
    return result


def run_deep_analysis(path: Path) -> Dict[str, Any]:
    """Run the complete non-destructive external forensic pipeline.

    The pipeline deliberately separates raw tool output from correlated findings.
    Binwalk is signature-only here; Foremost uses an isolated temporary output dir.
    """
    path = Path(path).resolve()
    results: Dict[str, Any] = {'target': str(path), 'tools': {}, 'correlation': []}

    def add(name: str, args: Sequence[str] = (), timeout: int = 120, target: Optional[Path] = path, target_position: str = 'append'):
        try:
            if not resolve(name)['installed']:
                results['tools'][name] = {'status': 'NOT_INSTALLED', **resolve(name)}
                return
            r = run(name, args=args, target=target, timeout=timeout, target_position=target_position)
            results['tools'][name] = {'status': 'EXECUTED', **r}
        except subprocess.TimeoutExpired as exc:
            results['tools'][name] = {'status': 'TIMEOUT', 'error': str(exc), **resolve(name)}
        except Exception as exc:
            results['tools'][name] = {'status': 'ERROR', 'error': str(exc), **resolve(name)}

    # Raw metadata from ExifTool. This is intentionally different from core metadata abstraction.
    if resolve('exiftool')['installed']:
        try:
            r = run('exiftool', ['-j', '-a', '-G1', '-s'], target=path, timeout=90)
            try:
                parsed = json.loads(r['stdout'])
            except Exception:
                parsed = None
            results['tools']['exiftool'] = {'status': 'EXECUTED', **r, 'parsed_json': parsed}
        except Exception as exc:
            results['tools']['exiftool'] = {'status': 'ERROR', 'error': str(exc), **resolve('exiftool')}
    else:
        results['tools']['exiftool'] = {'status': 'NOT_INSTALLED', **resolve('exiftool')}

    add('file', timeout=30)
    add('strings', args=['-n', '5'], timeout=60)
    add('ffprobe', args=['-v', 'quiet', '-print_format', 'json', '-show_format', '-show_streams'], timeout=90)
    # ffmpeg is a validation pass; output is suppressed by the tool itself.
    add('ffmpeg', args=['-hide_banner', '-loglevel', 'error', '-f', 'null', '-'], timeout=120, target=path, target_position='input')
    add('steghide', args=['info', '-p', ''], timeout=60)
    # Signature scan only: no automatic extraction into the evidence directory.
    add('binwalk', args=[], timeout=180)
    # Foremost is allowed to carve only into an isolated temporary directory.
    if resolve('foremost')['installed']:
        with tempfile.TemporaryDirectory(prefix='cyberhide_foremost_') as td:
            try:
                r = run('foremost', args=['-q', '-o', td], target=path, timeout=180)
                carved = []
                for f in Path(td).rglob('*'):
                    if f.is_file(): carved.append(str(f))
                results['tools']['foremost'] = {'status': 'EXECUTED', **r, 'carved_files': carved[:200]}
            except Exception as exc:
                results['tools']['foremost'] = {'status': 'ERROR', 'error': str(exc), **resolve('foremost')}
    else:
        results['tools']['foremost'] = {'status': 'NOT_INSTALLED', **resolve('foremost')}

    if resolve('zsteg')['installed'] and path.suffix.lower() in ('.png', '.bmp'):
        add('zsteg', args=['-a'], timeout=180)
    else:
        results['tools']['zsteg'] = {
            'status': 'SKIPPED', 'reason': 'Requires zsteg and a PNG/BMP target', **resolve('zsteg')
        }

    # Correlation rules are conservative: indicators are evidence, not proof.
    t = results['tools']
    if t.get('steghide', {}).get('status') == 'EXECUTED' and t['steghide'].get('returncode') == 0:
        results['correlation'].append({'severity': 'MEDIUM', 'finding': 'Steghide reports a recognizable carrier.'})
    if t.get('zsteg', {}).get('status') == 'EXECUTED' and 'lsb' in (t['zsteg'].get('stdout') or '').lower():
        results['correlation'].append({'severity': 'HIGH', 'finding': 'Zsteg reported an LSB-related indicator.'})
    if t.get('binwalk', {}).get('status') == 'EXECUTED' and t['binwalk'].get('stdout', '').strip():
        results['correlation'].append({'severity': 'MEDIUM', 'finding': 'Binwalk returned embedded/signature scan results.'})
    if t.get('foremost', {}).get('carved_files'):
        results['correlation'].append({'severity': 'HIGH', 'finding': 'Foremost carved one or more files from the target.'})
    if not results['correlation']:
        results['correlation'].append({'severity': 'INFO', 'finding': 'No external high-confidence indicator was correlated. This is not proof that the file is clean.'})
    return results
