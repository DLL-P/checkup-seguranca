# Estudo de caso: investigação e infiltração na LofyGang (Discord)

> **Base:** transcrição automática do vídeo "60 dias INFILTRADO no discord dos hackers que HACKEARAM o GOVERNO!" (canal Jansen Moreira, 15:23), um frame do vídeo e relatórios públicos sobre a LofyGang (Checkmarx, BleepingComputer, SecurityWeek, The Hacker News/ZenoX, JFrog).
>
> **Cuidados:**
> - A legenda é automática; nomes próprios saem distorcidos ("Loff Gang", "UF Gang" = Lofy Gang; "app.azar" = provavelmente `app.asar`).
> - Este documento **não reproduz** e-mails, nomes reais ou outros dados pessoais citados no vídeo. Os envolvidos aparecem por papel ("membro A", "fundador").
> - O que é dedução está marcado como **inferência**.
>
> Guia geral de métodos: [OSINT_ENGENHARIA_SOCIAL_METODOS.md](OSINT_ENGENHARIA_SOCIAL_METODOS.md).

---

## 1. Resumo do caso

Uma denúncia sobre um **site de mods de Minecraft com tema Hello Kitty** que distribuía malware leva o investigador a:
1. analisar o malware (infostealer simples);
2. pivotar do malware para o **site**, do site para o **WHOIS** e do WHOIS para um **e-mail**;
3. do e-mail para um **username recorrente**, dele para o **GitHub** e daí para a organização **LofyGang**;
4. de um vídeo musical publicado por membros para a lista de **apelidos**, do fundador para **GitHub, Roblox, TikTok, Zone-H, Instagram e MEI**;
5. de um vídeo de "julgamento" no Discord gravado por um membro para **pastas do Windows expostas na tela**, que ligam o grupo ao mod original e a **credenciais de sistemas do governo**;
6. a entrar no **servidor do Discord** e observar menções constantes a **SISBAJUD, BNMP e RENAJUD**;
7. a assistir, por dentro, ao pânico do grupo durante uma **operação policial (busca e apreensão)**, seguida da exclusão de servidor, vídeos e redes.

Lição central do próprio vídeo: *"na internet qualquer detalhe pode custar o seu anonimato"*. Nada exigiu técnica avançada; tudo veio de **deslizes repetidos de OPSEC** de um membro.

---

## 2. A cadeia de pivôs, passo a passo

| # | Entrada | Técnica | Saída | Ferramenta provável / equivalente |
|---|---|---|---|---|
| 1 | Denúncia de golpe (ticket no Discord do investigador) | Triagem de denúncia | Site do falso mod | — |
| 2 | Arquivo do mod | Análise de malware: o mod só **baixava** `test.exe` (por isso passava pelos antivírus); `server.exe` compactado em camadas → `app.asar` (app Electron/Node.js) | Infostealer básico, sem assinatura: rouba senhas, cartões, cookies, histórico | Sandbox (ANY.RUN, Triage), 7-Zip, `npx asar extract`, VirusTotal |
| 3 | Domínio do site | **WHOIS sem proteção de privacidade** | Nome, endereço, telefone, e-mail | WHOIS/RDAP, histórico (SecurityTrails, WhoisXML) |
| 4 | Nome do WHOIS | **Hipótese concorrente: laranja?** → decide pivotar pelo **e-mail**, não pelo nome | Evita acusar quem teve os dados usados | ACH (análise de hipóteses concorrentes) |
| 5 | E-mail | Busca do e-mail na web | Cadastros em lojas, **fóruns de hacking/estelionato**, um **recurso (contestação) defendendo outro domínio derrubado por golpe** (reincidência), **avaliações no Google Maps** | Google, holehe, Epieos/GHunt (Maps) |
| 6 | Uma conta estudantil ligada ao e-mail | O nome de exibição era o **username invertido** | Descobre o **handle recorrente** usado em tudo | Observação manual |
| 7 | Handle | Busca simples no Google | Mais contas, incluindo **GitHub** com repositórios suspeitos e **organização "LofyGang"** | Google, Sherlock/Maigret |
| 8 | Nome do grupo | Pesquisa de fontes abertas (notícias, fóruns, vídeo estrangeiro) | Contexto: grupo já conhecido internacionalmente | Relatórios de threat intel |
| 9 | Vídeo musical de um membro no YouTube | Assistir até o fim: **créditos/aparições de membros** | Lista de usernames do grupo | — |
| 10 | Handle do fundador | Busca por username | **Roblox** com histórico de nicks, **TikTok**, **comentário em loja online revelando o estado** | Sherlock/Maigret, histórico de nomes do Roblox |
| 11 | Handle do fundador | **Zone-H** (arquivo público de defacements) | Vários defaces assinados pelo fundador, pelo membro A e por outros | zone-h.org |
| 12 | GitHub do fundador | Leitura do perfil | Localização, bio "fundador da gang" (descrita como "grupo de programação"), site, Instagram, e-mail, convite do Discord | GitHub |
| 13 | Instagram | Leitura do perfil | Diz ser **CEO de um gateway de pagamentos** | — |
| 14 | Gateway de pagamentos | Consulta de **CNPJ/MEI** | Nome do titular (a razão social de MEI inclui o nome da pessoa). **Hipótese laranja descartada**: o nome bate com nicks antigos do Roblox e do Instagram | Receita Federal / BrasilAPI |
| 15 | Vídeo achado por um colaborador | Vídeo de "julgamento" (roasting) num servidor parceiro ("V9"), com **doxxing da vítima usando vazamentos governamentais** | Autor do vídeo = membro A (**foto do Discord igual à do Gmail**) | Comparação de avatar / busca reversa de imagem |
| 16 | Mesmo vídeo | Leitura do **compartilhamento de tela** gravado | Outras contas Discord, **tokens em uso**, **nomes de pastas do Windows**: `LofGov`, `LoginsGov`, `LofClean`, `Steal`, um "AV killer" e a pasta do **mod Hello Kitty** | Pausar quadro a quadro |
| 17 | Convite do Discord | Entrada com **persona**: questionário de admissão com ameaça ("sua conta do banco pode ser bloqueada") | Aceito horas depois no servidor principal | Sock puppet |
| 18 | Membros do servidor | Varredura de perfis | Perfis exibindo redes de parceiros. A **namorada de um membro** postava que ele "bloqueava a conta do banco" de quem ela não gostava | Análise de rede social de 2º grau |
| 19 | Conversas | Observação por semanas (mensagens **apagadas periodicamente**) | Menções e memes sobre **SISBAJUD**, **BNMP**, **RENAJUD**; prints de transferências e "ganhos"; fotos de membro em **viatura da Defesa Civil** | Captura contínua de tela |
| 20 | Operação policial | Observação em tempo real | Pânico, "limpem as máquinas", fuga para o interior, relato de busca e apreensão; anúncio de encerramento; ligação com o fundador do "V9" (vários grupos cooperando) | — |
| 21 | Após a operação | — | Servidor excluído, vídeo e música apagados, redes alteradas ou removidas. O site do mod foi denunciado e **derrubado** | Denúncia ao registrar/hospedagem |

### O frame do Maps
O print mostra a ficha de um comércio local no Google Maps e uma avaliação com gíria do meio. Corresponde ao passo 5: o e-mail do suspeito estava ligado a uma conta Google **ativa e de uso diário**, com avaliações no Maps. Avaliações costumam se concentrar perto de onde a pessoa vive ou circula. O vídeo não diz qual ferramenta foi usada; GHunt e Epieos fazem exatamente esse pivô (e-mail → conta Google → contribuições no Maps).

---

## 3. O esquema do grupo (o que o vídeo mostra + relatórios públicos)

```
[Isca]                         [Coleta]                    [Triagem]                     [Uso / Monetização]
Site de mod de Minecraft  →    Infostealer (Electron/    →  Pastas "LoginsGov",       →  Acesso (alegado) a SISBAJUD,
(tema Hello Kitty)             Node.js) rouba senhas,       "LofGov", "Steal":           BNMP, RENAJUD
Pacotes npm falsos (*)         cookies, cartões, tokens     logs separados por valor  →  Doxxing com dados do governo
                               do Discord                                              →  Venda de contas roubadas
                               "AV killer" desliga                                     →  Gateway de pagamento próprio
                               antivírus                                                   (MEI) (**)
```

(*) Vetor documentado nos relatórios de 2022 e 2026, não citado no vídeo.
(**) **Inferência:** o vídeo anuncia que o gateway seria "muito importante" para entender como eles ganham dinheiro, mas a parte publicada não detalha. Um gateway próprio é uma forma comum de receber pagamentos sem passar por intermediários que fazem análise de fraude.

**Sobre os sistemas citados (para dimensionar o risco):**
| Sistema | O que faz | Impacto de acesso indevido |
|---|---|---|
| **SISBAJUD** (CNJ) | Ordens judiciais de bloqueio, desbloqueio e transferência de valores em contas bancárias; consulta de saldos | Congelar contas de pessoas e empresas; descobrir quanto alguém tem |
| **BNMP** (CNJ) | Banco Nacional de Medidas Penais e Prisões: mandados de prisão e medidas cautelares | Criar ou sumir com mandados |
| **RENAJUD** (CNJ/Denatran) | Restrições judiciais sobre veículos em tempo real | Restringir carro de inocente ou liberar carro com restrição |

O vídeo deixa claro que o acesso é **alegado** pelo grupo (memes, ostentação, a frase "ser pego com o SISBAJUD logado"). Não há prova pública de uso. As pastas `LoginsGov`/`LofGov` indicam, no mínimo, **credenciais de sistemas governamentais em logs de infostealer**.

**Inferência mais provável sobre a origem do acesso:** credenciais ou sessões de servidores públicos, advogados ou serventuários roubadas por infostealer no computador pessoal (o mesmo vetor do mod). A invasão "do governo" começa fora do governo.

**"Carteiras falsas":** não aparece na transcrição do vídeo. Se veio de outro conteúdo, vale checar a fonte.

---

## 4. Raciocínios e boas práticas que o investigador aplicou

| Prática | Onde aparece | Por que importa |
|---|---|---|
| **Mudar de objeto quando o caminho acaba** | "Em vez de olhar o malware, fui olhar o site" | O malware era genérico; a infraestrutura era única |
| **Hipótese do laranja antes de acusar** | Pivota pelo e-mail, não pelo nome do WHOIS; descarta o laranja só quando nome do MEI + nicks antigos convergem | Evita a maior causa de erro em OSINT |
| **Distinguir conta descartável de conta pessoal** | E-mail com Maps, lojas, conta estudantil, anos de uso | Conta pessoal é ponte para a identidade |
| **Detalhe pequeno como chave** | Nome de exibição invertido revelou o handle | Variações (invertido, com números, com "_") são o mesmo identificador |
| **Corroborar por fontes independentes** | Avatar do Discord = avatar do Gmail; nome do MEI = nicks do Roblox | Uma aresta é hipótese; três independentes é atribuição |
| **Fontes históricas** | Zone-H, nicks antigos do Roblox | O passado, quando a OPSEC era pior, é onde estão os erros |
| **Ler a mídia que o alvo produz** | Música no YouTube (lista de membros), vídeo com tela compartilhada (pastas, tokens) | Conteúdo publicado pelo próprio grupo vaza estrutura e ferramentas |
| **OSINT de segundo grau** | Perfil da namorada revelando atividade | Quem protege a si mesmo raramente controla o que amigos e parceiros postam |
| **Colaboração** | O colaborador ("Caio") achou o vídeo-chave | Investigação é trabalho em equipe e com revisão cruzada |
| **Ação de mitigação** | Denunciou o site do mod e ele caiu | O objetivo defensivo (proteger vítimas) vem antes do "pegar o culpado" |

### O que o caso mostra sobre preservação de prova
Depois da operação, **quase tudo sumiu**: servidor, mensagens, vídeo, música, perfis. O servidor já apagava mensagens periodicamente. Quem não capturou na hora perdeu a evidência. Prática recomendada:
- capturar com URL, data e hora e hash (SHA-256) no momento em que vê;
- arquivar páginas públicas (archive.today, Wayback "Save Page Now") e baixar vídeos públicos enquanto estão no ar;
- registrar IDs do Discord (usuário, mensagem, servidor), que continuam úteis para a polícia pedir dados à plataforma mesmo após a exclusão.

---

## 5. Comportamentos do grupo que permitiram identificá-lo

1. **Reuso do mesmo handle por anos** em GitHub, Roblox, TikTok, Discord, fóruns e Zone-H.
2. **Conta pessoal usada na operação:** o e-mail do WHOIS era o mesmo do dia a dia (Maps, lojas, escola).
3. **WHOIS sem privacidade** num domínio usado para golpe.
4. **Reincidência pública:** contestou a queda de um domínio anterior com o mesmo e-mail.
5. **Ostentação:** vídeos, músicas, memes, prints de ganhos, fotos, "julgamentos" gravados.
6. **Gravação de tela sem cuidado**, expondo pastas, contas e tokens.
7. **Empresa formal (MEI) ligada ao fundador**, com nome real em cadastro público.
8. **Bio declarando "fundador da gang"** no GitHub.
9. **Exposição indireta por parceiros** nas redes.
10. **Vida pessoal e operação no mesmo ambiente** (mesmo PC, mesmo Google, mesmo Discord).

---

## 6. Lições de defesa

| Problema exposto | Controle recomendado |
|---|---|
| Malware disfarçado de mod passa pelo antivírus por ser só um "downloader" | Bloquear execução de binários não assinados (AppLocker/WDAC), EDR com análise comportamental, não depender só de assinatura |
| Malware com módulo "AV killer" | Proteção contra adulteração (tamper protection) ativa no antivírus/EDR |
| Credenciais de sistemas críticos do Judiciário em logs de infostealer | **MFA resistente a phishing** (certificado ICP-Brasil em token, FIDO2), sessão vinculada ao dispositivo, acesso apenas de máquinas gerenciadas |
| Uso de sessão/credencial legítima para ações de alto impacto | **Dupla validação** de ordens de bloqueio e mandados (vínculo com processo existente, segundo aprovador), **detecção de anomalias** (volume, horário, origem), auditoria com alertas, **registros-isca** que disparam alerta quando consultados |
| PC doméstico compartilhado com quem baixa mods | Política e conscientização: dispositivo usado para sistemas sensíveis não pode ser o mesmo do jogo; usuário do Windows separado no mínimo |
| Domínios de golpe registrados facilmente | Denúncia ao registrar e à hospedagem, Google Safe Browsing, Netcraft |
| Vazamentos governamentais usados em doxxing | Monitorar o próprio domínio/organização em fontes de vazamento e logs de stealer |

---

## 7. Ideias para o Checkup de Segurança derivadas do caso

| # | Check | Como implementar | Esforço |
|---|---|---|---|
| 1 | ✅ **O que o WHOIS do seu domínio expõe** (implementado: `app/checks/whois_exposure.py`) | Consulta RDAP do próprio domínio e alerta se nome, e-mail ou telefone pessoais aparecem. O caso mostra como o WHOIS abre toda a cadeia | Baixo |
| 2 | ✅ **Dependências maliciosas ou vulneráveis** (implementado: `app/checks/dependency_audit.py`) | `package.json`/`requirements.txt` ou repositório público → **OSV.dev** (gratuita, sem chave), incluindo avisos `MAL-` de pacotes maliciosos | Baixo/médio |
| 3 | **Tokens e webhooks do Discord expostos** | Estender `app/checks/leaked_secrets.py` com padrões de webhook e de token de bot | Baixo |
| 4 | **Domínio em logs de infostealer** | API de inteligência de infostealer por domínio (há provedores com endpoint OSINT gratuito; verificar termos) | Médio |
| 5 | **Seção "computador de casa"** no relatório | Linguagem simples: não instalar mod, cheat ou crack no computador usado para trabalho; usuário separado; passkey | Baixo |
| 6 | **Relatório de denúncia pronto** | Para domínios "sósia" já detectados: gerar texto com evidências para enviar ao registrar/hospedagem | Médio |

---

## Fontes

- Vídeo: "60 dias INFILTRADO no discord dos hackers que HACKEARAM o GOVERNO!", canal Jansen Moreira, YouTube (ID `NZ7bZBIMGOc`), transcrição automática
- Checkmarx — [LofyGang: software supply chain attackers organized, persistent and operating for over a year](https://checkmarx.com/blog/lofygang-software-supply-chain-attackers-organized-persistent-and-operating-for-over-a-year.md)
- BleepingComputer — [LofyGang hackers built a credential-stealing enterprise on Discord, NPM](https://www.bleepingcomputer.com/news/security/lofygang-hackers-built-a-credential-stealing-enterprise-on-discord-npm/)
- SecurityWeek — [LofyGang cybercrime group used 200 malicious NPM packages in supply chain attacks](https://www.securityweek.com/lofygang-cybercrime-group-used-200-malicious-npm-packages-supply-chain-attacks/)
- The Hacker News — [Brazilian LofyGang resurfaces](https://thehackernews.com/2026/04/brazilian-lofygang-resurfaces-after.html)
- GBHackers — [LofyStealer targets Minecraft players](https://gbhackers.com/lofystealer-targets-minecraft-players/)
- JFrog — [LofyGang Returns: From Fake undici to Full System Compromise](https://research.jfrog.com/post/lofygang-returns-a-dual-payload-npm-package/)
