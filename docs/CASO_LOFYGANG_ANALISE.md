# Estudo de caso: infiltração em comunidade de cibercrime no Discord ("Lofy")

> Base deste estudo:
> 1. **Descrição do vídeo** "60 dias INFILTRADO no discord dos hackers que HACKEARAM o GOVERNO!" (canal Jansen Moreira), conforme resumo do usuário: infiltração no grupo "Lofy" e o esquema de acesso a chaves/credenciais do governo, mods de Minecraft, carteiras falsas e Discord.
> 2. **Um frame do vídeo** (Google Maps com a ficha de um comércio e uma avaliação).
> 3. **Relatórios públicos** sobre a LofyGang (Checkmarx 2022, BleepingComputer, SecurityWeek, The Hacker News/ZenoX 2026, JFrog 2026).
>
> O vídeo não foi assistido diretamente. Onde algo é **inferência**, está marcado como tal. Guia geral de métodos: [OSINT_ENGENHARIA_SOCIAL_METODOS.md](OSINT_ENGENHARIA_SOCIAL_METODOS.md).

---

## 1. Quem é a LofyGang (o que é público)

| Ano | Atividade documentada | Fonte |
|---|---|---|
| 2021–2022 | ~200 pacotes maliciosos no **npm** (typosquatting e pacotes "úteis" com dependência maliciosa), mais de 50 contas de publicação | Checkmarx, BleepingComputer |
| 2022 | Roubo de **tokens do Discord**, cartões de crédito, contas de streaming e **Minecraft**; alteração do cliente Discord instalado para capturar cartão no checkout do Nitro | Checkmarx, SecurityWeek |
| 2022 | Comunidade própria: servidor no Discord, bot "Lofy Boost", tutoriais em vídeo, ferramentas vendidas/divulgadas no GitHub e em fóruns (Cracked.io) | Checkmarx, SecurityWeek |
| 2026 | Retorno com falso "hack" de Minecraft (**"Slinky"**) que entrega o **LofyStealer/GrabBot**: loader Node.js + payload C++ em memória, C2 hospedado no Brasil | ZenoX via The Hacker News, GBHackers |
| 2026 | Pacote npm falso (`undici` de imitação) com payload duplo JS + binário nativo | JFrog |

**Leitura:** não é um "grupo hacker de elite". É uma **economia** de baixo custo e alto volume: malware disfarçado de cheat/mod → logs de credenciais → revenda e uso de acessos → monetização via Discord.

---

## 2. A cadeia do esquema (modelo inferido)

Juntando a descrição do vídeo com o padrão público do grupo e do ecossistema brasileiro de "painéis":

```
[Isca]                     [Coleta]                  [Mercado]                    [Monetização]
Mod/cheat de Minecraft  →  Stealer rouba:          →  Logs vendidos/trocados    →  Contas revendidas
Pacote npm falso           - tokens do Discord         no Discord/Telegram          (jogos, streaming, Nitro)
Tutorial no YouTube        - senhas e cookies do      Separação por "valor":     →  Acesso a sistemas do gov
                             navegador                  .gov.br, bancos, e-mail      (credenciais de servidores)
                           - carteiras cripto                                     →  "Consultas" de dados pessoais
                           - sessões ativas                                       →  Documentos/"carteiras" falsos (*)
                                                                                  →  Golpes com dados obtidos
```

(*) **Inferência:** "carteiras falsas" pode significar documentos digitais falsificados (CNH, identidade, carteirinha) produzidos com acesso indevido a sistemas, ou carteiras cripto/apps de carteira falsos usados para roubar fundos. O vídeo é quem esclarece qual.

**"Chaves do gov" (inferência mais provável):** credenciais e cookies de sessão de **servidores públicos** capturados por infostealer no computador pessoal (muitas vezes o mesmo onde o filho joga Minecraft). Com isso, o grupo acessa sistemas governamentais como se fosse o servidor. Esse é o mesmo combustível dos "painéis de consulta" vendidos em Discord e Telegram.

**O ponto mais importante para defesa:** a invasão "do governo" provavelmente **não começa no governo**. Começa num cheat de jogo baixado num computador doméstico compartilhado. O perímetro real é a casa do funcionário.

---

## 3. Técnicas de investigação envolvidas

### 3.1 HUMINT virtual (infiltração)
Infiltração prolongada (60 dias) é **inteligência humana online**, não só OSINT passivo:

| Etapa | O que se faz | Por quê |
|---|---|---|
| Persona ("sock puppet") | Conta nova com histórico plausível, linguagem e interesses do meio (jogos, mods) | Comunidades fechadas desconfiam de contas vazias |
| Aculturação | Aprender gírias, cargos, regras do servidor, quem é "ref" (referência) | Erro de jargão denuncia o infiltrado |
| Ganho de confiança gradual | Participar sem pressa, fazer perguntas de iniciante, observar | Status em comunidade criminosa vem de tempo e "vouch" (aval) |
| Mapeamento da hierarquia | Donos, moderadores, vendedores, "staff", clientes | Diamond Model: separar adversário, capacidade e infraestrutura |
| Coleta contínua | Prints, IDs de usuário, IDs de mensagem, links de convite | Mensagens são apagadas e servidores somem |
| Saída segura | Encerrar sem revelar métodos e sem expor a si mesmo | Retaliação e doxxing do investigador são reais |

Limites: **não comprar** produto ilícito, não executar o malware fora de sandbox, não participar de crimes para "ganhar confiança", não acessar contas de terceiros, e entregar o material à polícia ou a canais oficiais. No Brasil a infiltração policial virtual tem regra própria (ECA art. 190-A, Lei 12.850 art. 10-A). Um particular não tem essa cobertura.

### 3.2 OSINT específico de Discord
| Técnica | Como funciona |
|---|---|
| **Snowflake ID → data de criação** | Todo ID (usuário, servidor, mensagem) contém o timestamp: `(id >> 22) + 1420070400000` ms. Mostra quando a conta foi criada e permite ordenar eventos |
| **Conexões do perfil** | Usuários vinculam Steam, Spotify, GitHub, YouTube, Xbox, Twitch e às vezes deixam visíveis. É ponte direta para identidade |
| **Reuso de apelido e avatar** | Mesmo nick/foto no Discord, Minecraft (NameMC mostra histórico de nomes e skins), GitHub, npm, YouTube |
| **Compartilhamento de tela e lives** | Barra de tarefas, nome de usuário do Windows, abas abertas, notificações, caminhos de arquivo (`C:\Users\<nome>\`) |
| **Áudio em calls** | Sotaque, sons de ambiente, horário, nomes falados |
| **Bots e infraestrutura** | Bots de venda e de "boost" têm token, host e painel. Painéis web têm domínio, certificado e IP pivotáveis |
| **Padrão de horário** | Horários de atividade revelam fuso e rotina (escola/trabalho) |

### 3.3 O que o frame mostra: Google Maps como rastro pessoal
O frame exibe o Google Maps com a ficha de um comércio local (delivery) e uma **avaliação** com linguagem do meio ("referência máxima"). Esse é um pivô clássico:

- Toda conta Google tem um **ID interno (Gaia ID)** ligado a e-mail, YouTube, Maps etc.
- A partir do e-mail, ferramentas como **GHunt** encontram o perfil de **contribuições do Maps** (avaliações, fotos).
- Avaliações tendem a se **concentrar perto de casa, escola ou trabalho**. Um agrupamento de avaliações em comércios de bairro (delivery, lanchonete, barbearia) estreita muito a região.
- O texto e a data da avaliação ajudam a confirmar que é a mesma pessoa (gírias iguais às do Discord, horário compatível).

**Insight:** o criminoso protege o Discord, mas usa a **mesma conta Google** para a vida comum. É o "identity bleed" típico: OPSEC forte no ambiente do crime e nenhuma no cotidiano.

### 3.4 Rastreio técnico do malware e da infraestrutura
| Artefato | Pivô |
|---|---|
| Pacotes npm maliciosos | Conta publicadora → e-mail do maintainer → outros pacotes do mesmo autor |
| Repositório GitHub do "cheat" | Commits trazem nome e e-mail do autor (`git log`), mesmo quando o perfil é falso |
| Webhook do Discord no código do stealer | Muito usado para exfiltração. O ID do webhook identifica o servidor/canal de destino |
| C2 no Brasil | IP → hospedagem → outros domínios no mesmo IP, certificados, histórico DNS |
| Strings em português, caminhos de compilação (PDB), nomes de usuário no build | Atribuição e pivô para outros binários (VirusTotal, MalwareBazaar) |

---

## 4. Comportamentos do grupo que permitem identificá-lo

1. **Necessidade de marketing:** precisam divulgar (tutoriais, YouTube, GitHub, Discord aberto). Todo canal de divulgação é coleta para o investigador.
2. **Público-alvo jovem e gamer:** atacantes e vítimas vêm frequentemente do mesmo meio, com OPSEC imatura dos dois lados.
3. **Status e exibição:** prints de "lucro", painéis e acessos postados para ganhar respeito.
4. **Reuso de identidade:** mesmo nick em Minecraft, Discord, GitHub e npm ao longo de anos (o grupo opera desde 2021).
5. **Persistência após exposição:** voltaram em 2026 com a mesma marca ("Lofy") e o mesmo nicho (Minecraft). A marca é ativo comercial, e isso facilita a atribuição.
6. **Mistura de vida pessoal e operação:** mesma conta Google, mesmo PC, mesmo celular.

---

## 5. Lições para defesa (organizações e governo)

| Problema exposto pelo caso | Controle recomendado |
|---|---|
| Credencial de servidor roubada em PC doméstico | **MFA resistente a phishing** (FIDO2/passkeys), acesso a sistemas críticos só de dispositivo gerenciado (acesso condicional), sessões curtas |
| Cookie de sessão roubado contorna MFA | Vincular sessão ao dispositivo (token binding / DBSC), reautenticar em ações sensíveis, invalidar sessões quando o IP ou o dispositivo muda |
| "Painéis" fazendo consultas em massa com credencial legítima | **Detecção de anomalia por volume e padrão de consulta** por usuário, limites de taxa, alertas de horário atípico, **honeytokens** (registros-isca cuja consulta dispara alerta) |
| Infostealer em máquina de funcionário | Monitorar a presença do domínio corporativo em **logs de infostealer**, forçar troca de senha e revogar sessões quando aparecer |
| Dependências npm/PyPI maliciosas | Lockfile, `npm ci`, revisão de novas dependências, scanners de supply chain (OSV, Socket, `npm audit signatures`), registro interno com allowlist |
| Jogos e mods em máquina de trabalho | Política de uso + bloqueio de execução não assinada (AppLocker/WDAC) + EDR |
| Tokens do Discord e webhooks vazados | Varredura de segredos em repositórios (já existe no Checkup para GitHub) |
| Comunidades criminosas falando da sua marca/órgão | Monitoramento de menções em Discord/Telegram (threat intel de fonte aberta) |

---

## 6. Ideias para o Checkup de Segurança derivadas do caso

Coerentes com o foco do projeto (autoverificação da própria empresa):

| # | Check | Como implementar | Observação |
|---|---|---|---|
| 1 | **Domínio em logs de infostealer** | API de inteligência de infostealer por domínio (ex.: Hudson Rock tem endpoint OSINT gratuito por domínio; verificar termos de uso) | Mostra quantos funcionários/clientes tiveram o PC infectado. É o vetor exato do caso |
| 2 | **Dependências maliciosas ou vulneráveis** | Usuário informa um repositório público ou envia `package.json`/`requirements.txt` → consulta na **OSV.dev** (gratuita, sem chave), incluindo avisos `MAL-` de pacotes maliciosos | Cobre o vetor npm da LofyGang |
| 3 | **Webhooks e tokens do Discord expostos** | Estender `leaked_secrets.py` com padrões de webhook (`discord.com/api/webhooks/…`) e de token de bot | Webhook vazado permite spam/phishing em nome da empresa |
| 4 | **Guia "PC de casa"** no relatório | Seção em linguagem simples: não instalar cheat/mod/"crack" no computador usado para trabalho, separar usuário do Windows, usar passkey | Fecha a ponte casa → empresa |
| 5 | **Checklist de MFA resistente a phishing** | Perguntas simples (usa app autenticador? chave física? SMS?) com nota | SMS e código OTP não protegem contra roubo de cookie |

Prioridade sugerida: **2 e 3** (baratos e sem chave de API), depois **1** (maior valor, mas depende de terceiro).

---

## Fontes

- Checkmarx — [LofyGang: software supply chain attackers organized, persistent and operating for over a year](https://checkmarx.com/blog/lofygang-software-supply-chain-attackers-organized-persistent-and-operating-for-over-a-year.md)
- BleepingComputer — [LofyGang hackers built a credential-stealing enterprise on Discord, NPM](https://www.bleepingcomputer.com/news/security/lofygang-hackers-built-a-credential-stealing-enterprise-on-discord-npm/)
- SecurityWeek — [LofyGang cybercrime group used 200 malicious NPM packages in supply chain attacks](https://www.securityweek.com/lofygang-cybercrime-group-used-200-malicious-npm-packages-supply-chain-attacks/)
- The Hacker News — [Brazilian LofyGang resurfaces](https://thehackernews.com/2026/04/brazilian-lofygang-resurfaces-after.html)
- GBHackers — [LofyStealer targets Minecraft players](https://gbhackers.com/lofystealer-targets-minecraft-players/)
- JFrog — [LofyGang Returns: From Fake undici to Full System Compromise](https://research.jfrog.com/post/lofygang-returns-a-dual-payload-npm-package/)
- Canaltech — [Brasileiros são alvo de ataque que tenta roubar credenciais do Discord](https://canaltech.com.br/seguranca/brasileiros-sao-alvo-de-ataque-que-tenta-roubar-credenciais-do-discord-222154/)
