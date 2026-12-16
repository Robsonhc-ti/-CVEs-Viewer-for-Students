export const mockCves = [
  {
    id: 'CVE-2024-21762',
    date: '2024-02-08',
    title: 'FortiOS SSL VPN — gravação fora dos limites',
    severity: 'Crítico',
    cvss: 9.6,
    attackVector: 'Rede · RCE',
    attackType: 'Ataque a Servidor / RCE',
    exploited: true,
    description:
      'Uma vulnerabilidade de gravação fora dos limites no FortiOS e no FortiProxy pode permitir que um invasor remoto, sem autenticação, execute comandos por meio de solicitações HTTP especialmente criadas ao serviço SSL VPN.',
    cpes: [
      { technology: 'Fortinet', product: 'FortiOS SSL VPN', version: '7.4.0 a 7.4.2' },
      { technology: 'Fortinet', product: 'FortiOS SSL VPN', version: '7.2.0 a 7.2.6' },
      { technology: 'Fortinet', product: 'FortiProxy', version: '7.2.0 a 7.2.2' },
    ],
    solucoes: [
      {
        type: 'Patch',
        title: 'Atualize para uma versão corrigida',
        description:
          'Aplique a versão corrigida indicada no aviso do fabricante para o ramo do FortiOS ou FortiProxy em uso.',
      },
      {
        type: 'Mitigação',
        title: 'Desative temporariamente o SSL VPN',
        description:
          'Se não for possível atualizar imediatamente, desative o acesso SSL VPN até que a correção possa ser aplicada.',
      },
    ],
    cwe: {
      id: 'CWE-787',
      title: 'Gravação fora dos limites',
      description:
        'O software grava dados além do limite de memória destinado ao objeto, podendo corromper estruturas internas.',
    },
    capecs: [
      {
        id: 'CAPEC-233',
        title: 'Ataque por estouro de memória',
        description:
          'O atacante envia dados cuidadosamente elaborados para sobrescrever memória e alterar o comportamento do programa.',
      },
    ],
    linksConfiaveis: [
      { label: 'Aviso de segurança da Fortinet', url: 'https://www.fortiguard.com/psirt/FG-IR-24-015' },
      { label: 'Registro CVE no NVD', url: 'https://nvd.nist.gov/vuln/detail/CVE-2024-21762' },
    ],
  },
  {
    id: 'CVE-2022-30190',
    date: '2022-05-30',
    title: 'Microsoft Support Diagnostic Tool — execução remota',
    severity: 'Alto',
    cvss: 7.8,
    attackVector: 'Local · interação do usuário',
    attackType: 'Engenharia Social / Client-Side',
    exploited: true,
    description:
      'A falha no Microsoft Support Diagnostic Tool (MSDT) pode ser explorada por meio de um documento especialmente criado. A abertura do arquivo pode levar à execução de comandos, por isso a engenharia social é um vetor relevante.',
    cpes: [
      { technology: 'Windows', product: 'Microsoft Windows 10', version: '21H2 e anteriores afetadas' },
      { technology: 'Windows', product: 'Microsoft Windows 11', version: '21H2' },
      { technology: 'Windows', product: 'Windows Server', version: '2019 e 2022' },
    ],
    solucoes: [
      {
        type: 'Patch',
        title: 'Instale a atualização de segurança',
        description:
          'Aplique as atualizações cumulativas da Microsoft correspondentes à edição e à versão do Windows.',
      },
      {
        type: 'Mitigação',
        title: 'Restrinja temporariamente o protocolo MSDT',
        description:
          'Em ambientes sem a atualização, avalie desabilitar o protocolo URL MSDT conforme as instruções oficiais da Microsoft.',
      },
    ],
    cwe: {
      id: 'CWE-94',
      title: 'Controle inadequado de geração de código',
      description:
        'Entradas não confiáveis podem influenciar comandos ou código executado pelo aplicativo.',
    },
    capecs: [
      {
        id: 'CAPEC-163',
        title: 'Exploração de vulnerabilidade de formato de arquivo',
        description:
          'Um arquivo especialmente criado é usado para acionar o comportamento vulnerável quando aberto pela vítima.',
      },
      {
        id: 'CAPEC-98',
        title: 'Phishing',
        description:
          'O atacante usa uma mensagem convincente para induzir a vítima a abrir conteúdo que aciona a vulnerabilidade.',
      },
    ],
    linksConfiaveis: [
      { label: 'Aviso de segurança da Microsoft', url: 'https://msrc.microsoft.com/update-guide/vulnerability/CVE-2022-30190' },
      { label: 'Registro CVE no NVD', url: 'https://nvd.nist.gov/vuln/detail/CVE-2022-30190' },
    ],
  },
  {
    id: 'CVE-2023-34362',
    date: '2023-05-31',
    title: 'MOVEit Transfer — injeção SQL',
    severity: 'Crítico',
    cvss: 9.8,
    attackVector: 'Rede · sem autenticação',
    attackType: 'Injeção de Dados',
    exploited: true,
    description:
      'Uma vulnerabilidade de injeção SQL no MOVEit Transfer pode permitir que um invasor não autenticado obtenha acesso não autorizado ao banco de dados da aplicação. A exploração foi observada em ataques reais.',
    cpes: [
      { technology: 'MOVEit', product: 'Progress MOVEit Transfer', version: '2023.0.0 a 2023.0.1' },
      { technology: 'MOVEit', product: 'Progress MOVEit Transfer', version: '2022.1.0 a 2022.1.5' },
      { technology: 'MOVEit', product: 'Progress MOVEit Transfer', version: '2021.0.0 a 2021.1.4' },
    ],
    solucoes: [
      {
        type: 'Patch',
        title: 'Atualize o MOVEit Transfer',
        description:
          'Instale a versão corrigida indicada pela Progress para o ramo utilizado e confirme a conclusão da atualização.',
      },
      {
        type: 'Mitigação',
        title: 'Restrinja o acesso enquanto atualiza',
        description:
          'Se a atualização não puder ser imediata, siga o procedimento de mitigação da Progress e investigue sinais de acesso indevido.',
      },
    ],
    cwe: {
      id: 'CWE-89',
      title: 'Neutralização inadequada de elementos SQL',
      description:
        'Dados controlados pelo usuário são incorporados a uma consulta SQL sem tratamento seguro, alterando sua lógica.',
    },
    capecs: [
      {
        id: 'CAPEC-66',
        title: 'Injeção SQL',
        description:
          'Entradas manipuladas modificam uma consulta SQL para acessar ou alterar dados além das permissões previstas.',
      },
    ],
    linksConfiaveis: [
      { label: 'Aviso de segurança da Progress', url: 'https://www.progress.com/security/moveit-transfer-and-moveit-cloud-vulnerability' },
      { label: 'Registro CVE no NVD', url: 'https://nvd.nist.gov/vuln/detail/CVE-2023-34362' },
    ],
  },
  {
    id: 'CVE-2024-0985',
    date: '2024-02-08',
    title: 'PostgreSQL PL/Perl — execução de código',
    severity: 'Médio',
    cvss: 4.3,
    attackVector: 'Local · privilégios de banco',
    attackType: 'Quebra de Acesso / Autenticação',
    exploited: false,
    description:
      'Uma falha na extensão PL/Perl do PostgreSQL pode permitir que um usuário com permissões para criar funções execute código com privilégios acima dos previstos. O risco depende de extensões habilitadas e da concessão de privilégios no banco.',
    cpes: [
      { technology: 'PostgreSQL', product: 'PostgreSQL', version: '16.0 a 16.1' },
      { technology: 'PostgreSQL', product: 'PostgreSQL', version: '15.0 a 15.5' },
      { technology: 'PostgreSQL', product: 'PostgreSQL', version: '14.0 a 14.10' },
    ],
    solucoes: [
      {
        type: 'Patch',
        title: 'Atualize para a versão corrigida',
        description:
          'Aplique a atualização de segurança do PostgreSQL correspondente à versão principal instalada.',
      },
      {
        type: 'Mitigação',
        title: 'Revise extensões e privilégios',
        description:
          'Até a atualização, limite a criação de funções e a instalação de extensões a administradores de confiança.',
      },
    ],
    cwe: {
      id: 'CWE-269',
      title: 'Gerenciamento inadequado de privilégios',
      description:
        'A aplicação não limita corretamente as permissões disponíveis durante uma operação privilegiada.',
    },
    capecs: [
      {
        id: 'CAPEC-122',
        title: 'Elevação de privilégios',
        description:
          'O atacante aproveita uma falha para obter capacidades que não deveriam estar disponíveis à sua conta.',
      },
    ],
    linksConfiaveis: [
      { label: 'Aviso de segurança do PostgreSQL', url: 'https://www.postgresql.org/support/security/CVE-2024-0985/' },
      { label: 'Registro CVE no NVD', url: 'https://nvd.nist.gov/vuln/detail/CVE-2024-0985' },
    ],
  },
  {
    id: 'CVE-2024-21626',
    date: '2024-01-31',
    title: 'runc — escape de contêiner',
    severity: 'Alto',
    cvss: 8.6,
    attackVector: 'Local · execução em contêiner',
    attackType: 'Configuração Incorreta',
    exploited: false,
    description:
      'Uma falha de manipulação de descritores de arquivo no runc pode permitir que um processo em um contêiner acesse o sistema de arquivos do host em determinadas condições. A exploração pode resultar em escape do contêiner e acesso não autorizado ao host.',
    cpes: [
      { technology: 'Docker', product: 'Docker Engine com runc', version: 'ambientes com runc vulnerável' },
      { technology: 'Linux', product: 'runc', version: '1.1.11 e anteriores' },
      { technology: 'Linux', product: 'Kubernetes com runtime baseado em runc', version: 'instalações afetadas' },
    ],
    solucoes: [
      {
        type: 'Patch',
        title: 'Atualize o runc e o runtime de contêiner',
        description:
          'Instale uma versão corrigida do runc e atualize a distribuição ou plataforma que o inclui.',
      },
      {
        type: 'Mitigação',
        title: 'Revise imagens e acessos ao host',
        description:
          'Evite executar cargas não confiáveis e revise montagens de diretórios do host até que todos os nós sejam atualizados.',
      },
    ],
    cwe: {
      id: 'CWE-668',
      title: 'Exposição de recurso a esfera de controle incorreta',
      description:
        'Um recurso interno é exposto a um contexto que não deveria ter acesso a ele.',
    },
    capecs: [
      {
        id: 'CAPEC-126',
        title: 'Abuso de funcionalidade de sistema',
        description:
          'O atacante usa uma funcionalidade legítima do sistema de forma inesperada para ultrapassar limites de segurança.',
      },
    ],
    linksConfiaveis: [
      { label: 'Aviso de segurança do runc', url: 'https://github.com/opencontainers/runc/security/advisories/GHSA-xr7r-f8xq-vfvv' },
      { label: 'Registro CVE no NVD', url: 'https://nvd.nist.gov/vuln/detail/CVE-2024-21626' },
    ],
  },
  {
    id: 'CVE-2021-23017',
    date: '2021-05-25',
    title: 'NGINX — vulnerabilidade no resolvedor DNS',
    severity: 'Baixo',
    cvss: 3.1,
    attackVector: 'Rede · configuração específica',
    attackType: 'Ataque a Servidor / RCE',
    exploited: false,
    description:
      'Uma falha de memória no resolvedor DNS do NGINX pode ocorrer quando a diretiva resolver está configurada e um servidor DNS malicioso responde com dados manipulados. A exposição depende da configuração e da origem das respostas DNS.',
    cpes: [
      { technology: 'Nginx', product: 'NGINX Open Source', version: '0.6.18 a 1.20.0' },
      { technology: 'Nginx', product: 'NGINX Plus', version: 'R14 a R25 P1' },
      { technology: 'Linux', product: 'NGINX em distribuições Linux', version: 'instalações com resolver habilitado' },
    ],
    solucoes: [
      {
        type: 'Patch',
        title: 'Atualize o NGINX',
        description:
          'Instale uma versão corrigida fornecida pela NGINX ou pela distribuição Linux utilizada.',
      },
      {
        type: 'Mitigação',
        title: 'Revise a configuração do resolvedor',
        description:
          'Confirme se a diretiva resolver é necessária e permita respostas DNS apenas de resolvedores confiáveis.',
      },
    ],
    cwe: {
      id: 'CWE-787',
      title: 'Gravação fora dos limites',
      description:
        'Uma condição de memória pode levar à escrita além do limite de um objeto durante o processamento da resposta.',
    },
    capecs: [
      {
        id: 'CAPEC-94',
        title: 'Manipulação de fluxo de tráfego',
        description:
          'O atacante influencia dados de rede processados pelo serviço para provocar comportamento inesperado.',
      },
    ],
    linksConfiaveis: [
      { label: 'Aviso de segurança do NGINX', url: 'https://nginx.org/en/security_advisories.html' },
      { label: 'Registro CVE no NVD', url: 'https://nvd.nist.gov/vuln/detail/CVE-2021-23017' },
    ],
  },
];
