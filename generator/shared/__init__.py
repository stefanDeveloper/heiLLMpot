"""Shared, protocol-agnostic building blocks for the Web and SSH generators.

Modules are intentionally import-light: ``institution``, ``manifest``,
``json_tools`` and ``schema`` depend only on the standard library. ``llm``
requires ``requests``/``python-dotenv`` and is imported lazily by callers.
"""
