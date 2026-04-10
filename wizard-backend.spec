# -*- mode: python ; coding: utf-8 -*-


a = Analysis(
    ['backend\\server.py'],
    pathex=['backend'],
    binaries=[],
    datas=[('static', 'static'), ('templates', 'templates'), ('dsc_module', 'dsc_module'), ('backend', 'backend')],
    hiddenimports=[],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=['IPython', 'PyQt5', 'matplotlib', 'PIL', 'numpy', 'sphinx', 'docutils', 'zmq'],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name='wizard-backend',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)
