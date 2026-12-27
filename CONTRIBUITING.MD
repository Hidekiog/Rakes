# Contribuindo

O valor está no código e na cobertura de navegadores.

## Antes do PR

1. `cargo fmt`
2. `cargo clippy --all-targets -- -D warnings`
3. `cargo build --release`

## Boas primeiras issues

- `good first issue`: suporte a Firefox (`key4.db` + NSS)
- `good first issue`: exportação de cookies
- `help wanted`: estabilizar o caminho `v20` por navegador

## Regras

- Um passo por arquivo: `browsers`, `db`, `crypto`, `elevator`
- Nada de dependência que exija runtime externo
- Mensagem de erro sempre dizendo o motivo, nunca só "falhou"