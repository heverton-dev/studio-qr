@echo off
echo Compilando QR Studio Pro para Windows (binario unico sem terminal)...
set CGO_ENABLED=0
go build -ldflags="-H windowsgui -s -w" -o qr-studio.exe .
if %errorlevel% neq 0 (
  echo Erro na compilacao. Verifique se o Go 1.22+ esta instalado.
  pause
  exit /b 1
)
echo Pronto! Execute qr-studio.exe com duplo clique.
pause
