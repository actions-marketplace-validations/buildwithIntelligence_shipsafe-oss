"""Embedded 15-entry public starter replacement map for installed MCP packages.

The open-core repository ships the same 15 entries in
``03_license_and_risk_alerts/safe_replacements.json``. This module lets a wheel
installed from PyPI resolve replacements when that workspace-relative data file
is not present.
"""

from __future__ import annotations

from typing import Any

STARTER_REPLACEMENTS: dict[str, dict[str, Any]] = {'pymupdf': {'trap_license': 'AGPL-3.0',
             'ecosystems': ['pypi'],
             'safe_replacements': [{'name': 'pypdfium2',
                                    'license': 'Apache-2.0 / BSD-3-Clause',
                                    'migration_note': 'Fast PDFium-based rendering & text '
                                                      'extraction with permissive licensing.',
                                    'compat_level': 'medium'},
                                   {'name': 'pypdf',
                                    'license': 'BSD-3-Clause',
                                    'migration_note': 'Pure-Python PDF reading, merging, '
                                                      'splitting, and text extraction.',
                                    'compat_level': 'medium'}]},
 'fitz': {'trap_license': 'AGPL-3.0',
          'ecosystems': ['pypi'],
          'safe_replacements': [{'name': 'pypdfium2',
                                 'license': 'Apache-2.0 / BSD-3-Clause',
                                 'migration_note': 'Direct permissive replacement for PyMuPDF/fitz '
                                                   'rendering and extraction.',
                                 'compat_level': 'medium'},
                                {'name': 'pypdf',
                                 'license': 'BSD-3-Clause',
                                 'migration_note': 'Pure-Python permissive alternative for PDF '
                                                   'manipulation.',
                                 'compat_level': 'medium'}]},
 'ultralytics': {'trap_license': 'AGPL-3.0',
                 'ecosystems': ['pypi'],
                 'safe_replacements': [{'name': 'onnxruntime',
                                        'license': 'MIT',
                                        'migration_note': 'Run permissively licensed ONNX '
                                                          'object-detection models (e.g., '
                                                          'Apache-2.0 RT-DETR / RF-DETR) without '
                                                          'AGPL exposure.',
                                        'compat_level': 'medium'},
                                       {'name': 'rf-detr',
                                        'license': 'Apache-2.0',
                                        'migration_note': 'Real-time object detection under '
                                                          'Apache-2.0 (includes explicit patent '
                                                          'grant).',
                                        'compat_level': 'medium'}]},
 'pyqt5': {'trap_license': 'GPL-3.0',
           'ecosystems': ['pypi'],
           'safe_replacements': [{'name': 'flet',
                                  'license': 'Apache-2.0',
                                  'migration_note': 'Cross-platform Flutter-backed Python '
                                                    'desktop/web UI under Apache-2.0.',
                                  'compat_level': 'medium'},
                                 {'name': 'nicegui',
                                  'license': 'MIT',
                                  'migration_note': 'MIT-licensed Python web/desktop UI framework.',
                                  'compat_level': 'medium'}]},
 'pyqt6': {'trap_license': 'GPL-3.0',
           'ecosystems': ['pypi'],
           'safe_replacements': [{'name': 'flet',
                                  'license': 'Apache-2.0',
                                  'migration_note': 'Cross-platform desktop/web UI under '
                                                    'Apache-2.0.',
                                  'compat_level': 'medium'},
                                 {'name': 'nicegui',
                                  'license': 'MIT',
                                  'migration_note': 'MIT-licensed Python web/desktop UI framework.',
                                  'compat_level': 'medium'}]},
 'mysqlclient': {'trap_license': 'GPL-2.0',
                 'ecosystems': ['pypi'],
                 'safe_replacements': [{'name': 'pymysql',
                                        'license': 'MIT',
                                        'migration_note': 'Pure-Python drop-in MySQL driver under '
                                                          'MIT (works with SQLAlchemy via '
                                                          'mysql+pymysql://).',
                                        'compat_level': 'medium'},
                                       {'name': 'asyncmy',
                                        'license': 'Apache-2.0',
                                        'migration_note': 'High-performance Cython async MySQL '
                                                          'driver under Apache-2.0.',
                                        'compat_level': 'medium'}]},
 'ghostscript': {'trap_license': 'AGPL-3.0',
                 'ecosystems': ['pypi', 'npm'],
                 'safe_replacements': [{'name': 'pypdfium2',
                                        'license': 'Apache-2.0 / BSD-3-Clause',
                                        'migration_note': 'Permissive PDF rasterization without '
                                                          'AGPL Ghostscript dependency.',
                                        'compat_level': 'medium'},
                                       {'name': 'qpdf',
                                        'license': 'Apache-2.0',
                                        'migration_note': 'Apache-2.0 structural PDF '
                                                          'transformation and linearization.',
                                        'compat_level': 'medium'}]},
 'minio': {'trap_license': 'AGPL-3.0',
           'ecosystems': ['pypi', 'npm', 'gomod'],
           'safe_replacements': [{'name': 'seaweedfs',
                                  'license': 'Apache-2.0',
                                  'migration_note': 'Apache-2.0 distributed S3-compatible object '
                                                    'store.',
                                  'compat_level': 'medium'},
                                 {'name': 's3rver',
                                  'license': 'MIT',
                                  'migration_note': 'Lightweight MIT S3 mock server for local '
                                                    'development and CI.',
                                  'compat_level': 'medium'}]},
 'github.com/minio/minio': {'trap_license': 'AGPL-3.0',
                            'ecosystems': ['gomod'],
                            'safe_replacements': [{'name': 'github.com/seaweedfs/seaweedfs',
                                                   'license': 'Apache-2.0',
                                                   'migration_note': 'Apache-2.0 S3-compatible '
                                                                     'object storage written in '
                                                                     'Go.',
                                                   'compat_level': 'medium'}]},
 'github.com/unidoc/unipdf': {'trap_license': 'AGPL-3.0',
                              'ecosystems': ['gomod'],
                              'safe_replacements': [{'name': 'github.com/pdfcpu/pdfcpu',
                                                     'license': 'Apache-2.0',
                                                     'migration_note': 'Apache-2.0 Go PDF '
                                                                       'processor (split, merge, '
                                                                       'validate, watermark, '
                                                                       'extract).',
                                                     'compat_level': 'medium'},
                                                    {'name': 'github.com/go-pdf/fpdf',
                                                     'license': 'MIT',
                                                     'migration_note': 'MIT-licensed Go PDF '
                                                                       'generation library.',
                                                     'compat_level': 'medium'}]},
 'redis-stack': {'trap_license': 'RSALv2/SSPLv1',
                 'ecosystems': ['npm', 'pypi'],
                 'safe_replacements': [{'name': 'valkey',
                                        'license': 'BSD-3-Clause',
                                        'migration_note': 'Linux Foundation BSD-3-Clause drop-in '
                                                          'wire-compatible Redis replacement.',
                                        'compat_level': 'medium'}]},
 'mongodb-sspl': {'trap_license': 'SSPL-1.0',
                  'ecosystems': ['npm', 'pypi'],
                  'safe_replacements': [{'name': 'ferretdb',
                                         'license': 'Apache-2.0',
                                         'migration_note': 'Apache-2.0 MongoDB-wire-compatible '
                                                           'proxy backed by PostgreSQL.',
                                         'compat_level': 'medium'},
                                        {'name': 'postgresql',
                                         'license': 'PostgreSQL (Permissive)',
                                         'migration_note': 'Permissive relational + JSONB document '
                                                           'database.',
                                         'compat_level': 'medium'}]},
 'chardet': {'trap_license': 'LGPL-2.1',
             'ecosystems': ['pypi'],
             'safe_replacements': [{'name': 'charset-normalizer',
                                    'license': 'MIT',
                                    'migration_note': 'Pure-Python MIT encoding detector used by '
                                                      'modern requests.',
                                    'compat_level': 'medium'}]},
 'highcharts': {'trap_license': 'Proprietary-Commercial',
                'ecosystems': ['npm'],
                'safe_replacements': [{'name': 'echarts',
                                       'license': 'Apache-2.0',
                                       'migration_note': 'Full-featured Apache-2.0 charting '
                                                         'library for commercial SaaS.',
                                       'compat_level': 'medium'},
                                      {'name': 'chart.js',
                                       'license': 'MIT',
                                       'migration_note': 'Lightweight MIT charting library.',
                                       'compat_level': 'medium'}]},
 'unrar': {'trap_license': 'UnRAR-Proprietary',
           'ecosystems': ['pypi', 'npm'],
           'safe_replacements': [{'name': 'zstandard',
                                  'license': 'BSD-3-Clause',
                                  'migration_note': 'Use permissive Zstandard or ZIP/TAR archives '
                                                    'instead of proprietary RAR.',
                                  'compat_level': 'medium'}]}}
