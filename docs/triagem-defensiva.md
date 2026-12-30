# Guia de triagem defensiva

Este roteiro acompanha o relatório de **demonstração fictícia**. É um exercício de decisão defensiva, não um relato de incidente, não um procedimento de exploração e não uma certificação.

## Como priorizar os cinco achados

| Prioridade do exemplo | Sinal observado | Próximo passo seguro |
| --- | --- | --- |
| Alta | Padrão atípico em arquivo de pacotes | Confirmar a procedência da captura e se havia atividade autorizada; correlacionar com logs existentes. |
| Média | Porta fora da referência | Confirmar inventário aprovado, finalidade do serviço e responsável antes de qualquer mudança. |
| Média | Associação de endereço e dispositivo conflitante | Revisar registros legítimos de alteração de equipamento e DHCP; pedir verificação humana. |
| Média | Dispositivo ausente da referência | Confirmar o inventário de ativos e a autorização do dispositivo. |
| Baixa | Serviço legado | Verificar se ainda é necessário e planejar substituição ou restrição com o responsável. |

## Evidência, contexto e decisão

1. Registre o identificador, a origem, o horário e o escopo do achado.
2. Diferencie **sinal observado** de **hipótese**: uma porta aberta ou um endereço novo não prova invasão.
3. Consulte logs autorizados já disponíveis; compare com a referência aprovada e mudanças planejadas.
4. Documente responsável, evidência, hipótese, mitigação proposta e data de revisão.
5. Não modifique regras de acesso ou dispositivos sem autorização humana. Se os indícios persistirem, encaminhe ao responsável pelo ambiente.

## Proteção dos dados

Não publique capturas, endereços, identificadores de dispositivos, senhas ou relatórios de uma rede real. O painel de portfólio usa exclusivamente o exemplo fictício incluído no repositório e expõe apenas contagens agregadas. Não há coleta ou tráfego ativo na geração do painel.

[Relatório sintético de exemplo](exemplo-relatorio.md) · [Resumo visual](painel-demo.svg)
