# QR Studio Pro — Manual de Instalação (Docker Swarm + Traefik e Desktop)

© Desenvolvido por Heverton Eduardo Peres • Licença MIT

## O que vem neste pacote
- `main.go`, `go.mod` e `web/index.html`: servidor completo em Go 1.22+ com interface embutida, login por senha no painel e sincronização automática de dados.
- `Dockerfile`: gera a imagem Docker final leve (~12 MB).
- `docker-stack.yml`: stack pronta para **Docker Swarm + Traefik** (`network_conexao`, `websecure`, `letsencryptresolver`) com HTTPS automático e volume persistente.
- `.env.example`: modelo de variáveis de ambiente já pré-preenchido com `qr.vpsconexao.org` e as configurações do seu Traefik.
- `build.bat` (Windows) e `build.sh` (macOS/Linux): compilação local opcional em binário único.

---

## 1. Subindo na sua VPS com Docker Swarm + Traefik (Passo a Passo Completo)

### Passo 1 — Enviar o `.zip` do Windows para a VPS
Abra o **PowerShell** no seu computador Windows e execute:
```powershell
scp "$env:USERPROFILE\Downloads\qr-studio-go-pack.zip" root@167.86.69.79:/root/
```
*(Se o arquivo foi salvo na Área de Trabalho, troque `Downloads` por `Desktop`.)*

### Passo 2 — Extrair o pacote e configurar o `.env` na VPS
Conecte na sua VPS via SSH (`ssh root@167.86.69.79`) e execute:
```bash
apt install -y unzip
unzip -o qr-studio-go-pack.zip
cd qr-studio-go
cp .env.example .env
nano .env
```
No editor `nano`:
1. Altere apenas `ADMIN_USER` e `ADMIN_PASS` para o login e senha que você deseja usar no painel (`QR_DOMAIN=qr.vpsconexao.org` e `TRAEFIK_NETWORK=network_conexao` já vêm preenchidos).
2. Salve pressionando **Ctrl + O** e depois **Enter**.
3. Saia pressionando **Ctrl + X**.

### Passo 3 — Compilar a imagem e subir a Stack no Docker Swarm
Ainda dentro da pasta `/root/qr-studio-go`, execute:
```bash
docker build -t qr-studio-pro:latest .
set -a && source .env && set +a
docker stack deploy -c docker-stack.yml qr-studio
```

### Passo 4 — Verificar se subiu corretamente
Acompanhe o status e os logs do serviço:
```bash
docker service ps qr-studio_qr-studio
docker service logs -f qr-studio_qr-studio
```
Quando aparecer `QR Studio Pro ativo em http://localhost:8080`, pressione **Ctrl + C** para sair dos logs.

### Como funciona o acesso depois de subir
- **Painel do Estúdio (`https://qr.vpsconexao.org/`):** solicita o `ADMIN_USER` e `ADMIN_PASS` definidos no `.env`.
- **QR Codes impressos (`https://qr.vpsconexao.org/r/seu-codigo`):** abrem **sem pedir senha** em qualquer celular (Android, iOS ou Desktop), registram a métrica automaticamente e exibem o Modal Universal do Google Drive ou fazem o redirecionamento.

---

## 2. Rodando Localmente no Desktop (Windows / macOS / Linux)
- **Windows:** execute `build.bat` (requer Go 1.22+) e abra `qr-studio.exe` com duplo clique.
- **macOS / Linux:** execute `chmod +x build.sh && ./build.sh && ./qr-studio`.
- Sem `ADMIN_PASS` definido no ambiente local, o painel abre direto sem pedir senha.
