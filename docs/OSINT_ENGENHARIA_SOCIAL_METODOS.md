# OSINT e Engenharia Social em Investigações: Métodos, Ferramentas e Aplicação Defensiva

> Guia de referência para profissionais de segurança: como investigadores cruzam dados abertos para identificar autores de golpes e fraudes, quais teorias e raciocínios estão por trás disso, e como transformar essas técnicas em **soluções de defesa**, incluindo ideias concretas para este projeto (Checkup de Segurança).
>
> Estudo de caso aplicado: [CASO_LOFYGANG_ANALISE.md](CASO_LOFYGANG_ANALISE.md).
>
> Escopo ético: tudo aqui é voltado a investigação defensiva, resposta a incidentes, threat intel e proteção de marca. Investigar pessoas físicas exige base legal (LGPD art. 7º/11, exercício regular de direito, investigação autorizada) e, quando o objetivo é responsabilização, envolvimento de autoridade policial e preservação de prova.

---

## 1. O modelo mental: por que criminosos são encontrados

Criminosos digitais raramente são identificados por uma técnica brilhante. São identificados porque **em algum ponto o mundo operacional (golpe) encosta no mundo pessoal (identidade real)**. O trabalho do investigador é achar esse ponto de contato.

### 1.1 Princípios que explicam quase todos os casos

| Princípio | O que diz | Como aparece na prática |
|---|---|---|
| **Princípio de Locard (versão digital)** | "Todo contato deixa um rastro." | Logs, metadados, cadastros, IP de acesso, horário de postagem, chave Pix, carteira cripto |
| **Falha de OPSEC por conveniência** | Segurança operacional é cara e cansativa; com o tempo, o criminoso relaxa | Reusa o mesmo username, e-mail, foto de perfil, senha, número de telefone ou template de site |
| **Identity bleed (vazamento de identidade)** | As personas "falsa" e "real" acabam compartilhando algum identificador | O e-mail de recuperação do perfil falso é o mesmo do perfil pessoal; o Pix cai na conta de um parente |
| **Ponto de saque (cash-out) é o gargalo** | Todo golpe precisa converter vítima em dinheiro utilizável | Conta laranja, Pix, exchange com KYC, compra de bens: aqui a identidade real é obrigatória |
| **Vaidade e necessidade de reconhecimento** | Criminosos se exibem para ganhar status no grupo ou vender "serviços" | Postam lucros, carros, prints de painel, anunciam em Telegram/Discord |
| **Persistência histórica** | A internet esquece pouco | Wayback Machine, caches, histórico de WHOIS/DNS, prints de terceiros, dumps vazados |
| **Economia de escala do crime** | Golpes são "produtos" replicados com kits | O mesmo kit de phishing, o mesmo ID de analytics, o mesmo favicon em dezenas de domínios |

**Insight central:** a investigação não busca "a pessoa". Busca **identificadores**, e as **arestas** entre eles, até que uma aresta toque em um identificador com KYC (banco, operadora, exchange, CPF/CNPJ) ou em uma foto/rosto/lugar reconhecível.

### 1.2 Pivoting: a técnica que move tudo

Pivotar é usar um dado encontrado como ponto de partida para a próxima busca:

```
Número do WhatsApp do golpista
   └─> foto de perfil ──> busca reversa de imagem ──> perfil no Instagram
   └─> salvo na agenda ──> nome exibido em apps (Telegram, Pix, Waze, etc.)
   └─> chave Pix ──> nome parcial + banco (exibidos ao iniciar transferência)
            └─> nome parcial + cidade ──> redes sociais, Diário Oficial, processos
                    └─> username recorrente ──> Sherlock/Maigret ──> fórum, GitHub, jogos
                            └─> e-mail no GitHub/fórum ──> vazamentos ──> telefone pessoal
```

Cada seta é uma **hipótese a confirmar**, não um fato. Bom investigador anota a fonte e o grau de confiança de cada aresta.

---

## 2. Teorias e frameworks de raciocínio

### 2.1 Ciclo de Inteligência
Planejamento → Coleta → Processamento → Análise → Disseminação → Feedback.
Na prática de OSINT: **defina a pergunta antes de coletar** ("quem controla este domínio?" é melhor que "descobrir tudo sobre o golpe"). Sem pergunta, o investigador se afoga em dados.

### 2.2 Análise de Hipóteses Concorrentes (ACH, Richards Heuer, CIA)
Em vez de procurar evidências que confirmam a primeira suspeita (viés de confirmação), lista-se todas as hipóteses e procura-se a evidência que **elimina** cada uma.
- Ex.: "o perfil X é o golpista" vs. "X teve a foto roubada" vs. "X é um laranja".
- Fotos de perfil roubadas e contas de laranjas são **muito** comuns: é aqui que investigações amadoras acusam inocentes.

### 2.3 Código do Almirantado (confiabilidade da fonte × credibilidade da informação)
Classifica cada dado de A1 (fonte confiável, informação confirmada) a F6 (não avaliável). Força a separar "o que sei" de "o que acho".

### 2.4 Modelo Diamante (Diamond Model)
Todo evento de intrusão/golpe tem 4 vértices: **Adversário – Capacidade – Infraestrutura – Vítima**. Saber 2 vértices permite pivotar para os outros. Ex.: infraestrutura (domínio) → capacidade (kit de phishing) → outras vítimas → adversário.

### 2.5 Pirâmide da Dor (David Bianco)
Hashes e IPs são triviais de trocar; domínios um pouco menos; **artefatos de ferramenta e TTPs** (forma de operar) são caros de mudar. Investigações duradouras miram TTPs e hábitos, não só IOCs.

### 2.6 MITRE ATT&CK: Reconnaissance (TA0043)
O que o investigador faz com o criminoso é **o mesmo que o atacante faz com a empresa** antes do golpe: coletar identidades de vítimas (T1589), informações da organização (T1591), infraestrutura (T1590), buscar em sites abertos (T1593), phishing para informação (T1598). Estudar OSINT é estudar a fase de reconhecimento do ataque.

### 2.7 Protocolo de Berkeley (ONU/UC Berkeley, 2020)
Padrão internacional para investigações digitais de fonte aberta com valor probatório: coleta preservada, hash, registro de data/hora, cadeia de custódia, minimização de dano.

### 2.8 Psicologia da engenharia social (Cialdini + extensões)
| Gatilho | Uso pelo golpista | Uso pelo investigador (scambaiting / pretexto) |
|---|---|---|
| Autoridade | "Sou do banco / da polícia" | Passar-se por "nova vítima" com dinheiro ou por "comprador" |
| Urgência/escassez | "Sua conta será bloqueada em 30 min" | Criar pressa para o golpista cometer erro de OPSEC |
| Reciprocidade | "Te dei um bônus, agora confirme o código" | Oferecer "algo" para receber um dado (outra chave Pix, outro número) |
| Prova social | Depoimentos falsos, grupos cheios | Entrar em grupos/canais do golpe para mapear a operação |
| Afinidade/simpatia | Golpe do falso parente, romance scam | Rapport prolongado: o golpista relaxa e fala demais |
| Ganância | "Investimento com 30% ao mês" | Isca de "vítima rica": o golpista revela a conta de recebimento |

**Insight:** a isca mais produtiva costuma ser **pedir para pagar**. Para receber, o golpista precisa entregar um identificador financeiro, e identificadores financeiros têm KYC.

---

## 3. Plataformas e ferramentas (por tipo de identificador)

> Legenda: 🆓 gratuita/open source · 💲 paga/freemium · ⚠️ uso sensível (privacidade/legal)

### 3.1 Usernames e perfis
| Ferramenta | Para quê |
|---|---|
| **Sherlock** 🆓 | Verifica um username em centenas de sites |
| **Maigret** 🆓 | Como o Sherlock, mas extrai dados dos perfis e gera relatório/grafo |
| **WhatsMyName** 🆓 | Base de sites mantida pela comunidade, com interface web |
| **Social Analyzer** 🆓 | Busca e pontua probabilidade de ser a mesma pessoa |
| Wayback Machine / archive.today 🆓 | Versões antigas de perfis apagados |

### 3.2 E-mail
| Ferramenta | Para quê |
|---|---|
| **holehe** 🆓 | Descobre em quais serviços um e-mail tem conta (via fluxo de "esqueci senha") |
| **GHunt** 🆓 | Dados públicos de contas Google (avaliações no Maps, fotos, calendário público) |
| **Epieos** 💲 | Agrega holehe + Google + outros numa interface web |
| **Have I Been Pwned** 💲 | Em quais vazamentos o e-mail aparece |
| **Intelligence X / DeHashed** 💲⚠️ | Busca em dumps e vazamentos (conteúdo, não só presença) |
| Hunter.io / phonebook.cz 💲 | Padrões de e-mail corporativo de um domínio |

### 3.3 Telefone
| Ferramenta / técnica | Para quê |
|---|---|
| **PhoneInfoga** 🆓 | Operadora, tipo de linha, buscas automatizadas |
| Salvar na agenda e abrir apps (WhatsApp, Telegram, Signal) ⚠️ | Foto, "recado", nome exibido, presença online |
| Iniciar Pix pela chave telefone/e-mail ⚠️ | Mostra nome (parcial) e instituição do recebedor **antes** de confirmar |
| Twilio Lookup 💲 | Tipo de linha (móvel/fixo/VoIP); VoIP é sinal forte de golpe |

### 3.4 Imagens, rostos e geolocalização
| Ferramenta | Para quê |
|---|---|
| **Google Lens, Yandex Images, Bing Visual, TinEye** 🆓 | Busca reversa: origem da foto, se foi roubada, outras contas |
| **PimEyes / FaceCheck.ID** 💲⚠️ | Reconhecimento facial na web aberta (alto risco ético/legal) |
| **ExifTool** 🆓 | Metadados (GPS, câmera, data, software) de arquivos originais |
| **FotoForensics / Forensically** 🆓 | Detecção de edição (ELA, clones) |
| **Google Earth / Street View / Mapillary** 🆓 | Confirmar local de uma foto |
| **SunCalc** 🆓 | Hora/data aproximadas pela sombra |
| **Overpass Turbo** 🆓 | Consultas no OpenStreetMap ("farmácia ao lado de igreja a 200 m de um rio") |
| GeoSpy e similares (IA) 💲 | Sugere localização por características visuais |

### 3.5 Domínios, sites e infraestrutura (o mais útil para defesa)
| Ferramenta | Para quê |
|---|---|
| **WHOIS / RDAP, Registro.br** 🆓 | Titular, datas, registrar. `.br` exige CPF/CNPJ (ponto de KYC) |
| **SecurityTrails, DomainTools, WhoisXML** 💲 | **Histórico** de WHOIS e DNS: o dado de antes de ativar a privacidade |
| **crt.sh / Censys certs** 🆓 | Certificados TLS → subdomínios e domínios irmãos |
| **urlscan.io** 🆓 | Captura do site, requisições, IPs, tecnologias; busca por hash de página |
| **VirusTotal (Relations/Graph)** 🆓💲 | Domínios ↔ IPs ↔ arquivos relacionados |
| **Shodan / Censys / FOFA / ZoomEye** 💲 | Serviços expostos; busca por **favicon hash**, título, cabeçalho, JARM |
| **BuiltWith / DNSlytics / SpyOnWeb** 💲 | **Mesmo ID de Google Analytics / GTM / AdSense / Meta Pixel** em vários sites = mesmo dono |
| **Wayback Machine** 🆓 | Conteúdo antigo, contatos que depois foram removidos |
| **CertStream** 🆓 | Feed em tempo real de certificados emitidos (detectar phishing nascendo) |

**Técnica de ouro:** sites de golpe são feitos em escala. Identificadores "de bastidor" (analytics, pixel, favicon, chaves de API no JS, nomes de pasta do kit, e-mail de contato no código-fonte, comentários HTML) quase nunca são trocados entre os clones.

### 3.6 Financeiro e cripto
| Ferramenta | Para quê |
|---|---|
| Exploradores (Etherscan, Tronscan, mempool.space) 🆓 | Seguir fluxo de fundos |
| **Breadcrumbs, OXT, Arkham** 🆓💲 | Visualização de fluxos e rótulos de carteiras |
| **Chainabuse** 🆓 | Carteiras já denunciadas |
| Chainalysis / TRM / Elliptic 💲 | Atribuição profissional (uso por órgãos e exchanges) |

Padrão recorrente: o golpista usa USDT na rede TRON, e o dinheiro converge para uma **exchange com KYC**. Aí entra ofício/ordem judicial.

### 3.7 Mensageiros e comunidades
| Ferramenta | Para quê |
|---|---|
| TGStat, Telemetr, buscadores de canais Telegram 🆓 | Mapear canais/grupos de venda de golpes, painéis, "consultas" |
| Discord (servidores públicos), fóruns 🆓 | Venda de kits, logs de infostealer, recrutamento de laranjas |

### 3.8 Brasil: fontes públicas oficiais
| Fonte | Para quê |
|---|---|
| Receita Federal / **BrasilAPI** (CNPJ) 🆓 | Sócios, endereço, data de abertura (CNPJ "de ontem" é bandeira vermelha) |
| **Registro.br** 🆓 | Titular de domínios `.br` |
| JusBrasil, Escavador, tribunais (PJe/e-SAJ) 🆓💲 | Processos anteriores, reincidência |
| Diários Oficiais (Querido Diário) 🆓 | Nomeações, licitações, empresas |
| Portal da Transparência 🆓 | Vínculos com governo, benefícios |
| Consumidor.gov.br / Reclame Aqui 🆓 | Padrão de reclamações contra empresa/site |

### 3.9 Orquestração, grafo e evidência
| Ferramenta | Para quê |
|---|---|
| **Maltego** 💲 | Grafo de entidades com "transforms" automáticos (padrão da indústria) |
| **SpiderFoot** 🆓 | Automação de OSINT com 200+ módulos; modo self-host |
| **OSINT Framework** (osintframework.com) 🆓 | Índice de ferramentas por categoria |
| **Hunchly** 💲 | Captura automática de toda página visitada, com hash (cadeia de custódia) |
| Obsidian / Gephi / draw.io 🆓 | Mapa de vínculos manual |
| Canarytokens 🆓⚠️ | Links/arquivos-isca que avisam quando abertos (IP, user-agent) |

> ⚠️ Iscas que capturam IP (Canarytokens, Grabify) em pessoas: úteis, mas avalie a legalidade e prefira repassar o resultado à polícia. Hoje a maioria dos golpistas usa VPN/4G CGNAT, então o IP sozinho raramente identifica alguém sem dados da operadora (porta lógica + horário).

---

## 4. Comportamentos recorrentes dos criminosos (e o que exploram)

| Comportamento | Por que acontece | Sinal para o investigador |
|---|---|---|
| Reuso de username/e-mail/senha | Memória e preguiça | Busca de username em massa |
| Mesma foto em vários perfis | Construir persona dá trabalho | Busca reversa de imagem |
| Horários regulares de atividade | Rotina humana | **Análise de fuso**: posts entre 9h e 18h de um fuso específico |
| Idioma, gírias, erros recorrentes | Estilometria inconsciente | Regionalismos ("mano", "bagulho", "oxe") e erros padrão |
| Testar o golpe na própria conta | Validar o kit | Primeiras entradas no log/painel são do próprio autor |
| Exibição de lucro | Status no grupo | Fotos com reflexos, placas, fachadas → geolocalização |
| Uso de laranjas | Isolar o risco | O laranja costuma ser parente, vizinho ou alguém recrutado em rede social: há vínculo social |
| Pressa sob pressão | Medo de perder a vítima | Envia outro número, outra chave, outro link, cada um sendo um novo identificador |
| Infraestrutura "barata" | Custo | Mesmos registrars, provedores e IPs; domínios registrados em lote no mesmo dia |

---

## 5. Metodologia aplicável (playbook genérico)

1. **Defina a pergunta e o limite legal.** Quem? Onde está o dinheiro? Quantas vítimas? Sob qual base legal?
2. **Prepare a OPSEC do investigador.** Máquina/VM separada, navegador dedicado, persona ("sock puppet") com histórico plausível, VPN, nunca a conta pessoal. O investigador também deixa rastro (ex.: "visualizou seu perfil" no LinkedIn).
3. **Inventarie os identificadores iniciais.** Número, link, chave Pix, e-mail, prints, áudio, comprovante, cabeçalho de e-mail.
4. **Preserve antes de mexer.** Print + URL + data/hora + hash (SHA-256), arquivo WARC ou Hunchly. Golpistas apagam tudo rápido.
5. **Pivote em largura, depois em profundidade.** Para cada identificador, rode as buscas de baixo custo; aprofunde só onde aparecer aresta nova.
6. **Monte o grafo.** Nós = identificadores; arestas = relação + fonte + confiança (A–F / 1–6).
7. **Teste hipóteses concorrentes.** Foto roubada? Laranja? Vítima de account takeover? Homônimo?
8. **Busque o ponto de KYC.** Banco, operadora, exchange, registro de domínio `.br`, CNPJ. É onde a autoridade consegue a identidade com certeza.
9. **Dissemine de forma acionável.** Relatório com linha do tempo, grafo, evidências com hash, grau de confiança, e o que **não** foi confirmado.
10. **Encaminhe.** Delegacia de crimes cibernéticos, MED do Pix (até 80 dias), banco, registrar (abuse), hospedagem, CERT.br, SaferNet, e takedown via Google Safe Browsing/Netcraft.

---

## 6. Insights para construir soluções de segurança

O ponto mais valioso: **as mesmas técnicas que acham o criminoso mostram o que o criminoso acha sobre você.** Isso dá duas famílias de produto:

### 6.1 "Visão do atacante" (OSINT defensivo sobre a própria organização)
Reconhecimento é a fase 1 de todo ataque de engenharia social. Mostrar à empresa o que está exposto reduz a matéria-prima do golpista:
- e-mails e nomes de funcionários descobríveis (padrão `nome.sobrenome@`) → base para spear phishing e golpe do "CEO";
- organograma e cargos no LinkedIn → quem é alvo de BEC (financeiro, RH);
- metadados de documentos públicos (PDF/DOCX do site: autor, usuário de rede, versão de software);
- subdomínios esquecidos (crt.sh), painéis administrativos indexados, buckets públicos;
- dados no WHOIS, telefones e e-mails pessoais em páginas de contato;
- credenciais em vazamentos e logs de infostealer.

### 6.2 "Caça à infraestrutura do golpe" (proteção de marca e threat intel)
Quando um golpe usa o nome da empresa, as técnicas de pivoting servem para derrubar **o cluster inteiro**, não só um site:
- monitorar CertStream e novos registros com o nome da marca;
- a partir de um site falso, pivotar por analytics ID, favicon hash, IP, registrar e data → achar os clones;
- gerar pacote de denúncia (evidência + hash) para hospedagem, registrar e Safe Browsing.

### 6.3 Humanos como sensores
- Treinamento que mostra a cada funcionário **o que dá para descobrir sobre ele** (com consentimento) é muito mais eficaz que slide genérico.
- Canal simples de "recebi algo estranho" + análise automatizada transforma cada tentativa de golpe em inteligência.

---

## 7. Ideias concretas para o Checkup de Segurança

Coerentes com a linha do projeto (autoverificação da **própria** empresa, sem busca reversa de pessoas):

| # | Check / recurso | Técnica OSINT por trás | Fonte | Esforço |
|---|---|---|---|---|
| 1 | **Subdomínios expostos e esquecidos** | Transparência de certificados | crt.sh (sem chave) | Baixo |
| 2 | **Risco de subdomain takeover** | CNAME apontando para serviço desprovisionado (S3, Heroku, GitHub Pages...) | DNS + fingerprints (lista "can-i-take-over-xyz") | Baixo |
| 3 | **Metadados em documentos públicos** | Buscar PDFs/DOCX do domínio e extrair autor/software | Busca no site + ExifTool/pypdf | Médio |
| 4 | **Padrão de e-mail corporativo descobrível** | Mesmo raciocínio do atacante para spear phishing | Página do site + vazamentos (HIBP) | Médio |
| 5 | **Typosquat contínuo (evolução do check atual)** | Monitorar novos certificados com o nome da marca | CertStream (websocket) | Médio |
| 6 | **Clones do site da empresa** | Favicon hash e título iguais em outros IPs | Shodan (`http.favicon.hash`) / urlscan | Médio |
| 7 | **Análise de link/mensagem suspeita** | Expandir URL, idade do domínio, WHOIS, captura | RDAP + urlscan.io + Safe Browsing | Médio |
| 8 | **Análise de cabeçalho de e-mail** | Verificar SPF/DKIM/DMARC do remetente real, caminho de relays | Parser local (sem dados externos) | Baixo |
| 9 | **Validação de boleto/fornecedor** | Banco emissor + CNPJ beneficiário batem com o fornecedor esperado? CNPJ recém-aberto? | Linha digitável + BrasilAPI | Médio |
| 10 | **Exposição no histórico** | Arquivos/páginas sensíveis que já estiveram online | Wayback CDX API | Baixo |
| 11 | **Canary tokens para a empresa** | Detectar vazamento interno (planilha-isca, credencial-isca) | Canarytokens self-hosted | Médio |

Itens 1, 2, 8 e 10 são os mais baratos e cabem no formato atual (`app/checks/*.py`, sem chave obrigatória).

---

## 8. Armadilhas e limites

- **Homônimos e fotos roubadas** são a principal causa de acusação errada. Nunca exponha publicamente um suspeito.
- **Justiça com as próprias mãos / exposição** pode configurar crime (calúnia, difamação, art. 154-A do CP para acesso indevido) e atrapalha a investigação oficial.
- **Não acesse sistemas** do golpista, mesmo com credenciais vazadas: isso é invasão.
- **Dados de vazamento** têm uso legal controverso; use para verificar a própria exposição, não para perfilar terceiros.
- **IA generativa** já cria fotos, vozes e documentos falsos: confirme a origem antes de atribuir.
- **A sua OPSEC importa:** golpistas também fazem OSINT de quem os investiga.

---

## 9. Para estudar mais

- Michael Bazzell, *OSINT Techniques* (livro de referência, atualizado periodicamente)
- Bellingcat: guias e toolkit público (Bellingcat Online Investigations Toolkit)
- *Berkeley Protocol on Digital Open Source Investigations* (ONU, 2020)
- Richards Heuer, *Psychology of Intelligence Analysis* (ACH, vieses)
- Robert Cialdini, *As Armas da Persuasão*
- Christopher Hadnagy, *Social Engineering: The Science of Human Hacking*
- MITRE ATT&CK: tática Reconnaissance (TA0043)
- Trace Labs (CTFs de OSINT para pessoas desaparecidas: prática legal e ética)
