@echo off
if defined OMNIBUS_HARNESS_PYTHON ("%OMNIBUS_HARNESS_PYTHON%" "%~dp0helm" %*) else (python "%~dp0helm" %*)
