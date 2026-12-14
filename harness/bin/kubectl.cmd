@echo off
if defined OMNIBUS_HARNESS_PYTHON ("%OMNIBUS_HARNESS_PYTHON%" "%~dp0kubectl" %*) else (python "%~dp0kubectl" %*)
