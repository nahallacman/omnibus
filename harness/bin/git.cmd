@echo off
if defined OMNIBUS_HARNESS_PYTHON ("%OMNIBUS_HARNESS_PYTHON%" "%~dp0git" %*) else (python "%~dp0git" %*)
