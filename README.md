Verificador de Segurança de Sites

Este é um projeto solo em Python desenvolvido para verificar parâmetros de segurança de um site de forma automatizada, sem a necessidade de um pentest manual inicial.
O objetivo é facilitar a identificação dos principais pontos de atenção relacionados a segurança, auxiliando tanto times de DevSecOps quanto times de desenvolvimento.

Objetivo principal:
O projeto está em fase de homologação para execução de testes diários em sites internos da Sapore.
Ele permite identificar vulnerabilidades de forma ágil, servindo como uma camada preventiva antes de análises mais aprofundadas.

O que é verificado?

Atualmente, os principais pontos de retorno do sistema são:
Portas abertas do servidor
Endereço IP associado ao domínio
Validade do certificado SSL (data de expiração)
Versão do WordPress (se utilizado)
Verificação de domínios específicos relacionados
Controle de acesso ao desenvolvimento do site

Próximos Passos:

Expansão dos testes para ambientes externos.
Integração com ferramentas de monitoramento contínuo.
Relatórios automatizados para as equipes de segurança e desenvolvimento.
