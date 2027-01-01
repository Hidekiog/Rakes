# ⚡ Rakes

<div align="center">

**Extrai credenciais salvas de navegadores baseados em Chromium no Windows.**

Um binário. Sem runtime, sem instalador, sem driver.

![Windows](https://img.shields.io/badge/OS-Windows-0078D4?style=flat-square&logo=windows)
![Rust](https://img.shields.io/badge/Made%20with-Rust-orange?style=flat-square&logo=rust)
![License](https://img.shields.io/badge/License-MIT-blue?style=flat-square)

<img src="docs/rakes.gif" alt="Rakes rodando exemplo: extrai usuário e senha salvos do Chrome e do Edge" width="760">

</div>

### Preview

```console
$ rakes

NAVEGADOR  PERFIL    ORIGEM                       USUÁRIO     SENHA
Chrome     Default   https://exemplo.com/login    dev@local   hunter2!
Edge       Default   https://banco.exemplo.com    dev@local   S3nh@F0rte
```

Roda na máquina do usuário logado e imprime o que o navegador guardou.

---

### 📑 Índice

| | |
|:---|:---|
| ⚙️ [Como funciona](#-como-funciona) | 📦 [Instalação](#-instalação) |
| 🚀 [Uso](#-uso) | 🚩 [Opções](#-opções) |
| 💻 [Perfil de outra máquina](#-perfil-de-outra-máquina) | 🌐 [Navegadores](#-navegadores) |
| ⚠️ [Limitações](#️-limitações) | 🗺️ [Roadmap](#️-roadmap) |
| ⚖️ [Aviso](#️-aviso) | 📄 [Licença](#-licença) |

---

### ⚙️ Como funciona

Nada de hook, injeção ou driver. São quatro passos:

| Etapa | Processo |
|:---:|:---|
| `01` | Copia o SQLite `Login Data` do perfil (o arquivo fica travado pelo navegador, por isso a cópia). |
| `02` | Lê `Local State` e decodifica `os_crypt.encrypted_key` de base64. |
| `03` | Remove o prefixo `DPAPI` e chama `CryptUnprotectData` — o Windows entrega a chave AES-256 porque o processo roda como o usuário. |
| `04` | Para cada blob: `v10`/`v11` são AES-256-GCM (nonce de 12 bytes após o prefixo), o restante é DPAPI legado. |

> O ponto central: a proteção é do usuário, não do navegador. Se você executa como ele, você lê tudo.

---

### 📦 Instalação

**A partir do código**

```console
$ cargo build --release
$ .\target\release\rakes.exe
```

**Build sem rastro de caminho no binário**

O `--remap-path-prefix` troca o caminho do seu `%USERPROFILE%` por `/build` dentro do executável, para não vazar a estrutura de diretórios de quem compilou:

```powershell
$env:RUSTFLAGS="--remap-path-prefix=$env:USERPROFILE=/build"; cargo build --release
```

**Requisitos**

| Sistema | Permissão | Runtime |
|:---|:---|:---|
| Windows 10 ou 11 | Usuário comum — sem elevação | Nenhum. Sem DLL, sem .NET, sem Python |

---

### 🚀 Uso

```console
$ rakes
```

Lista as credenciais salvas em todos os perfis dos navegadores suportados.

**Saída estruturada, para encaixar em pipeline:**

```console
$ rakes --json
```

```json
[
  {
    "browser": "Chrome",
    "profile": "Default",
    "origin": "https://exemplo.com/login",
    "username": "dev@local",
    "password": "hunter2!",
    "status": "ok"
  }
]
```

---

### 🚩 Opções

| Flag | Efeito |
|:---|:---|
| `--user-data <dir>` | Usa um diretório User Data copiado de outra máquina |
| `--key <b64>` | Injeta a chave AES pronta (32 bytes em base64) |
| `--no-elevated` | Desliga a tentativa de decifrar v20 |
| `--all` | Mostra também as linhas ilegíveis, com o motivo |
| `--json` / `--csv` | Saída estruturada |
| `--stealth` | realoca para `%TEMP%` e apaga o binário ao sair |
| `--stealth-deep` | limpa também Prefetch e histórico do PowerShell |

---

### 💻 Perfil de outra máquina

```console
$ robocopy "%LOCALAPPDATA%\Google\Chrome\User Data" C:\dump /E
$ rakes --user-data C:\dump --all
```

A chave é DPAPI do usuário original, então copiar o User Data sozinho não basta. Rode na máquina de origem, ou extraia a chave por outro meio e use --key.

---

### 🌐 Navegadores

| Status | Navegador | Motor |
|:---:|:---|:---|
| ✅ | Google Chrome | Chromium |
| ✅ | Microsoft Edge | Chromium |
| ✅ | Brave | Chromium |
| ✅ | Vivaldi | Chromium |
| ✅ | Chromium | Chromium |
| ✅ | Opera | Chromium |
| ❌ | Firefox | NSS — fora de escopo |

---

### ⚠️ Limitações

- **v20 (app-bound, Chrome 127+):** depende do serviço de elevação do navegador. Se o navegador estiver fechado ou o contrato COM mudar, cai. Use `--all` para ver o que ficou de fora.
- **Firefox não é suportado:** usa NSS (`key4.db` + `logins.json`), mecanismo diferente.
- **Precisa rodar como o usuário dono do perfil:** como SYSTEM ou em outra conta, o DPAPI falha.
- **Só Windows.**
- **Não descriptografa cookie de sessão nem token OAuth:** só usuário/senha salvos.
- - `--stealth-deep` precisa de admin para remover Prefetch; sem isso, os `.pf` ficam
- Amcache, UserAssist e log de eventos não são limpos

---

### 🗺️ Roadmap

| Status | Recurso |
|:---:|:---|
| ✅ | Firefox (`key4.db`, AES-CBC com chave derivada) |
| ✅ | Exportar cookies (`Network/Cookies`, mesma cripto) |
| ✅ | Dump de `Web Data` (cartão, autofill) |
| ⬜ | Modo `--stealth`: apagar binário e limpar rastro |

---

### ⚖️ Aviso

Uso educacional. Rode na própria máquina primeiro; os dados não saem dela.

### 📄 Licença

**MIT**

---

<div align="center">

**Feito em Rust.**

<sub>Nenhum byte sai da máquina.</sub>

</div>
