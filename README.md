# SisDiárias (v15.0) — Base com Dados em JSON

Aplicação web corporativa de gestão de diárias em Alagoas com **HTML, CSS, JavaScript e dados de teste em JSON** separados para facilitar manutenção e testes locais, preservando integralmente o layout, cores e funcionalidades da versão oficial **v15.0**.

## Estrutura de Arquivos

- `index.html` — Estrutura HTML das telas e dos 12 modais (mantém `<style id="dynamic-print-orientation">` para alternância Paisagem/Retrato na impressão).
- `css/styles.css` — Variáveis CSS White-Label, scrollbar e regras `@media print`.
- `js/app.js` — Lógica completa da aplicação (SHA-256, RBAC, cálculos, CRUD, calendário, relatórios, espelhos oficiais e persistência em `localStorage`).
- `data/seed-data.json` — Base inicial de testes em JSON (84 municípios de Alagoas, setores, veículos, usuários com senha `123456`, viagens e devoluções/ressarcimentos).

## Como Executar para Testes

Como o sistema carrega `./data/seed-data.json` via `fetch()`, abra a pasta `sisdiarias-v15` por meio de qualquer servidor HTTP local:

- **VS Code:** extensão *Live Server* (clique com o botão direito em `index.html` → *Open with Live Server*).
- **Python:**
  ```bash
  python -m http.server 8080
  ```
  Acesse `http://localhost:8080`.
- **Node.js:**
  ```bash
  npx serve .
  ```

## Credenciais Iniciais de Teste (senha: `123456`)

- `admin` — Administrador
- `gestor` — Gestor
- `rosalvo` — Diretoria
- `bernardo` — Usuário Comum
