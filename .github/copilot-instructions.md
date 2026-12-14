# Diretrizes permanentes do projeto cve-study-monitor

## Objetivo do projeto

- Desenvolver um sistema web responsivo, com abordagem **Mobile-First** e suporte completo a desktop.
- A aplicação deve ajudar estudantes e profissionais a monitorar e estudar vulnerabilidades em Português (Brasil), de forma clara e didática.
- Os dados devem conectar, em uma leitura unificada, **CVE -> CPE -> CWE -> CAPEC**, explicando a vulnerabilidade, os produtos afetados, a fraqueza relacionada e os padrões de ataque associados.
- O chat tutor deve oferecer apoio contextual por meio da Gemini e considerar o contexto da vulnerabilidade selecionada pelo usuário.
- O projeto deve estar preparado para evoluir até um uso corporativo, sem introduzir complexidade incompatível com a fase atual.

## Stack e arquitetura

- Utilize **Node.js** com **ES Modules**: mantenha `"type": "module"` no `package.json`.
- Utilize **Express** no backend.
- Utilize **HTML5 semântico**, **CSS3 moderno** e **JavaScript Vanilla** com módulos ES no frontend.
- Não utilize frameworks ou bibliotecas de interface externas enquanto não houver uma necessidade explícita.
- A fase atual é a construção do esqueleto do projeto e a validação dos fluxos com dados simulados.
- Os dados simulados devem ficar organizados em `mockData.js` ou em módulos equivalentes claramente identificados.
- Banco de dados, APIs externas e integrações reais devem ser encapsulados para serem adicionados posteriormente, sem acoplar o fluxo principal à implementação específica.

## Regras de domínio e classificação

- Todo texto visível na interface deve estar em **Português (Brasil)**, com linguagem clara, simples e didática.
- Cada vulnerabilidade deve ser classificada exclusivamente em uma destas categorias de ataque:
  1. `"Ataque a Servidor / RCE"`
  2. `"Engenharia Social / Client-Side"`
  3. `"Injeção de Dados"`
  4. `"Quebra de Acesso / Autenticação"`
  5. `"Configuração Incorreta"`
- Preserve os nomes oficiais das categorias exatamente como escritos acima.
- Não misture categorias, crie sinônimos de classificação ou atribua mais de uma categoria a uma vulnerabilidade.
- O chat tutor deve operar de forma **stateless** no servidor.
- O histórico do chat deve permanecer apenas na sessão do navegador, sem persistência pesada em banco de dados.
- Ao implementar o tutor contextual, envie ao modelo apenas o contexto necessário da vulnerabilidade atual e o histórico leve necessário para a interação.
- Não exponha chaves de API, credenciais ou dados sensíveis no frontend ou no repositório.

## Padrões de código

- Prefira código modular, com funções pequenas e responsabilidade única.
- Use nomes claros e significativos para variáveis, funções, arquivos e módulos.
- Separe responsabilidades: dados simulados, lógica de domínio, controladores, serviços e apresentação devem permanecer distintos quando aplicável.
- Mantenha módulos frontend e backend em ES Modules e siga os padrões já existentes no projeto.
- Evite duplicação de lógica e reutilize utilitários somente quando isso reduzir claramente complexidade.
- Evite dependências desnecessárias e prefira recursos nativos compatíveis com Node.js.
- Preserve compatibilidade com hospedagem Node.js compartilhada, especialmente a **Hostinger**, evitando requisitos privilegiados, processos em segundo plano obrigatórios e configurações não suportadas.
- Priorize solução simples, previsível e fácil de manter a uma complexidade antecipada.

## Interface e experiência

- Desenvolva a interface com HTML semântico e CSS responsivo.
- Comece pelos requisitos móveis e valide a mesma leitura de dados em telas maiores.
- Garanta navegação por teclado, foco visível e estrutura lógica de títulos.
- Use mensagens de erro, estados vazios e estados de carregamento em Português (Brasil).
- Mantenha hierarquia visual clara para explicar relações entre CVE, CPE, CWE e CAPEC.
- Evite elementos visuais puramente decorativos quando eles não contribuírem para o estudo ou entendimento da vulnerabilidade.

## Implementação futura

- Banco de dados e APIs externas devem ser introduzidos por meio de interfaces ou serviços substituíveis.
- Os módulos que usam dados simulados devem poder trocar a fonte de dados sem exigir alterações amplas na interface.
- Integrações com CVE, CPE, CWE, CAPEC e Gemini devem ser tratadas como integrações externas isoladas.
- Inclua validação de entrada e tratamento explícito de erros em serviços e endpoints.
