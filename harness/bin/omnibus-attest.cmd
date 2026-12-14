@echo off
if defined OMNIBUS_HARNESS_PYTHON ("%OMNIBUS_HARNESS_PYTHON%" "%~dp0omnibus-attest" %*) else (python "%~dp0omnibus-attest" %*)
