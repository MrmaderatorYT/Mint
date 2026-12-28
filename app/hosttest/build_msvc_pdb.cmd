@echo off
setlocal
rem Run from the repository root in an x64 MSVC developer command prompt.
rem Publish only the final EXE/PDB pairs. The /Zi compiler databases stay local.
if not exist out\pdb mkdir out\pdb || exit /b 1
if not exist out\pdb-obj mkdir out\pdb-obj || exit /b 1
for %%O in (Od O2) do (
    cl.exe /nologo /c /%%O /Zi /GS- /GR- /Zl ^
        /Foout\pdb-obj\%%O.obj /Fdout\pdb-obj\%%O.pdb ^
        app\hosttest\fixtures\pdb_matrix.cpp || exit /b 1
    link.exe /nologo /machine:x64 /debug:full /incremental:no /opt:noref,noicf ^
        /entry:entry /subsystem:console /nodefaultlib /implib:out\pdb-obj\%%O.lib ^
        /out:out\pdb\msvc-x86_64-%%O.exe /pdb:out\pdb\msvc-x86_64-%%O.pdb ^
        out\pdb-obj\%%O.obj || exit /b 1
)
