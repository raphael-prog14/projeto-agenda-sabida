const express = require('express');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const app = express();
const PORT = process.env.PORT || 3000;
const DATA_DIR = path.join(__dirname, 'data');
const DURACAO_SESSAO_MS = 7 * 24 * 60 * 60 * 1000; // 7 dias

app.use(express.json({ limit: '100kb' }));
app.use(express.static(path.join(__dirname, 'public')));

if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });

// =================================================================
// FUNÇÕES AUXILIARES (banco em arquivos JSON)
// =================================================================
function lerDados(arquivo) {
  const caminho = path.join(DATA_DIR, arquivo);
  if (!fs.existsSync(caminho)) {
    fs.writeFileSync(caminho, '[]', 'utf-8');
    return [];
  }
  const conteudo = fs.readFileSync(caminho, 'utf-8').trim();
  if (!conteudo) return [];
  // Se o JSON estiver corrompido, lança erro (em vez de devolver [] e
  // sobrescrever todos os dados na próxima gravação).
  return JSON.parse(conteudo);
}

function salvarDados(arquivo, dados) {
  const caminho = path.join(DATA_DIR, arquivo);
  const temporario = caminho + '.tmp';
  // Grava em arquivo temporário e renomeia: evita arquivo pela metade se der erro.
  fs.writeFileSync(temporario, JSON.stringify(dados, null, 2), 'utf-8');
  fs.renameSync(temporario, caminho);
}

// =================================================================
// SENHAS E SESSÕES
// =================================================================
function hashSenha(senha) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(senha, salt, 64).toString('hex');
  return `scrypt$${salt}$${hash}`;
}

function conferirSenha(senha, armazenado) {
  if (typeof armazenado !== 'string') return false;
  const [tipo, salt, hash] = armazenado.split('$');
  if (tipo !== 'scrypt' || !salt || !hash) return false;
  const calculado = crypto.scryptSync(senha, salt, 64);
  const original = Buffer.from(hash, 'hex');
  return original.length === calculado.length && crypto.timingSafeEqual(original, calculado);
}

const hashToken = (token) => crypto.createHash('sha256').update(token).digest('hex');

// Migra senhas antigas em texto puro para hash (roda uma vez ao iniciar)
(function migrarSenhas() {
  const usuarios = lerDados('usuarios.json');
  let mudou = false;
  usuarios.forEach((u) => {
    if (u.senha && !u.senhaHash) {
      u.senhaHash = hashSenha(String(u.senha));
      delete u.senha;
      mudou = true;
    }
  });
  if (mudou) salvarDados('usuarios.json', usuarios);
})();

function autenticar(req, res, next) {
  const cabecalho = req.headers.authorization || '';
  const token = cabecalho.startsWith('Bearer ') ? cabecalho.slice(7) : '';
  if (!token) return res.status(401).json({ erro: 'Não autenticado.' });

  const sessao = lerDados('sessoes.json').find(
    (s) => s.tokenHash === hashToken(token) && s.expira > Date.now()
  );
  if (!sessao) return res.status(401).json({ erro: 'Sessão expirada. Faça login novamente.' });

  req.usuarioId = String(sessao.usuarioId);
  req.tokenHash = sessao.tokenHash;
  next();
}

// Limite simples de tentativas de login por IP
const tentativasLogin = new Map();
function limitarLogin(req, res, next) {
  const agora = Date.now();
  const recentes = (tentativasLogin.get(req.ip) || []).filter((t) => agora - t < 15 * 60 * 1000);
  if (recentes.length >= 10) {
    return res.status(429).json({ erro: 'Muitas tentativas. Aguarde alguns minutos.' });
  }
  req.registrarFalha = () => {
    recentes.push(agora);
    tentativasLogin.set(req.ip, recentes);
  };
  next();
}

// =================================================================
// 1. AUTENTICAÇÃO
// =================================================================
const REGEX_EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

app.post('/api/cadastro', (req, res) => {
  const nome = String(req.body.nome || '').trim();
  const email = String(req.body.email || '').trim().toLowerCase();
  const usuario = String(req.body.usuario || '').trim();
  const senha = String(req.body.senha || '');

  if (!nome || !email || !usuario || !senha) {
    return res.status(400).json({ erro: 'Todos os campos são obrigatórios.' });
  }
  if (!REGEX_EMAIL.test(email)) return res.status(400).json({ erro: 'E-mail inválido.' });
  if (senha.length < 6) return res.status(400).json({ erro: 'A senha deve ter pelo menos 6 caracteres.' });

  const usuarios = lerDados('usuarios.json');
  const existe = usuarios.some(
    (u) => String(u.email).toLowerCase() === email ||
           String(u.usuario).toLowerCase() === usuario.toLowerCase()
  );
  if (existe) return res.status(400).json({ erro: 'E-mail ou Usuário já cadastrado.' });

  usuarios.push({ id: crypto.randomUUID(), nome, email, usuario, senhaHash: hashSenha(senha) });
  salvarDados('usuarios.json', usuarios);
  res.status(201).json({ mensagem: 'Usuário cadastrado com sucesso!' });
});

app.post('/api/login', limitarLogin, (req, res) => {
  const email = String(req.body.email || '').trim().toLowerCase();
  const senha = String(req.body.senha || '');

  const user = lerDados('usuarios.json').find((u) => String(u.email).toLowerCase() === email);
  if (!user || !conferirSenha(senha, user.senhaHash)) {
    req.registrarFalha();
    return res.status(401).json({ erro: 'E-mail ou senha incorretos!' });
  }

  const token = crypto.randomBytes(32).toString('hex');
  const sessoes = lerDados('sessoes.json').filter((s) => s.expira > Date.now());
  sessoes.push({ tokenHash: hashToken(token), usuarioId: String(user.id), expira: Date.now() + DURACAO_SESSAO_MS });
  salvarDados('sessoes.json', sessoes);

  res.json({ sucesso: true, token, usuario: { id: user.id, nome: user.nome, email: user.email } });
});

app.post('/api/logout', autenticar, (req, res) => {
  salvarDados('sessoes.json', lerDados('sessoes.json').filter((s) => s.tokenHash !== req.tokenHash));
  res.json({ mensagem: 'Sessão encerrada.' });
});

// =================================================================
// 2. CRUD GENÉRICO (atividades, provas, alarmes, disciplinas, desempenho)
//    - sempre filtra pelo usuário logado (ninguém vê/apaga dado de outro)
// =================================================================
const PRIORIDADES = ['Normal', 'Média', 'Importante'];
const REGEX_DATA = /^\d{4}-\d{2}-\d{2}$/;
const REGEX_HORA = /^([01]\d|2[0-3]):[0-5]\d$/;

function validarDataHoraPrioridade(item) {
  if (item.data) {
    if (!REGEX_DATA.test(item.data) || isNaN(new Date(item.data + 'T00:00:00'))) return 'Data inválida.';
  }
  if (item.hora && !REGEX_HORA.test(item.hora)) return 'Horário inválido.';
  if (item.prioridade && !PRIORIDADES.includes(item.prioridade)) return 'Prioridade inválida.';
  return null;
}

function registrarCrud({ rota, arquivo, campos, obrigatorios, mensagem, padroes = {}, inicial = {}, validar, editaveis }) {
  const base = `/api/${rota}`;

  app.get(base, autenticar, (req, res) => {
    res.json(lerDados(arquivo).filter((i) => String(i.usuarioId) === req.usuarioId));
  });

  app.post(base, autenticar, (req, res) => {
    const item = {};
    for (const campo of campos) {
      let valor = req.body[campo];
      if (typeof valor === 'string') valor = valor.trim().slice(0, 5000);
      if (valor === undefined || valor === null || valor === '') valor = padroes[campo] !== undefined ? padroes[campo] : '';
      item[campo] = valor;
    }
    if (obrigatorios.some((c) => item[c] === '')) return res.status(400).json({ erro: mensagem });

    const erro = validar ? validar(item) : null;
    if (erro) return res.status(400).json({ erro });

    const novo = {
      id: crypto.randomUUID(),
      usuarioId: req.usuarioId,
      ...item,
      ...inicial,
      criadoEm: new Date().toISOString()
    };
    const itens = lerDados(arquivo);
    itens.push(novo);
    salvarDados(arquivo, itens);
    res.status(201).json(novo);
  });

  if (editaveis) {
    app.patch(`${base}/:id`, autenticar, (req, res) => {
      const itens = lerDados(arquivo);
      const item = itens.find((i) => String(i.id) === req.params.id && String(i.usuarioId) === req.usuarioId);
      if (!item) return res.status(404).json({ erro: 'Registro não encontrado.' });
      for (const [campo, valido] of Object.entries(editaveis)) {
        if (campo in req.body) {
          if (!valido(req.body[campo])) return res.status(400).json({ erro: `Valor inválido para ${campo}.` });
          item[campo] = req.body[campo];
        }
      }
      salvarDados(arquivo, itens);
      res.json(item);
    });
  }

  app.delete(`${base}/:id`, autenticar, (req, res) => {
    const itens = lerDados(arquivo);
    const indice = itens.findIndex((i) => String(i.id) === req.params.id && String(i.usuarioId) === req.usuarioId);
    if (indice === -1) return res.status(404).json({ erro: 'Registro não encontrado.' });
    itens.splice(indice, 1);
    salvarDados(arquivo, itens);
    res.json({ mensagem: 'Registro excluído.' });
  });
}

registrarCrud({
  rota: 'atividades', arquivo: 'atividades.json',
  campos: ['disciplina', 'titulo', 'tema', 'descricao', 'data', 'hora', 'prioridade'],
  obrigatorios: ['titulo', 'data'], mensagem: 'Título e Data são obrigatórios.',
  padroes: { prioridade: 'Normal' }, inicial: { status: 'Pendente' },
  validar: validarDataHoraPrioridade,
  editaveis: { status: (v) => ['Pendente', 'Concluída'].includes(v) }
});

registrarCrud({
  rota: 'provas', arquivo: 'provas.json',
  campos: ['disciplina', 'nome', 'data', 'hora', 'tema', 'conteudo', 'prioridade', 'obs'],
  obrigatorios: ['nome', 'data'], mensagem: 'Nome da prova e data são obrigatórios.',
  padroes: { prioridade: 'Normal' }, validar: validarDataHoraPrioridade
});

registrarCrud({
  rota: 'alarmes', arquivo: 'alarmes.json',
  campos: ['disciplina', 'titulo', 'data', 'hora', 'prioridade', 'obs'],
  obrigatorios: ['titulo', 'data', 'hora'], mensagem: 'Título, data e hora são obrigatórios.',
  padroes: { prioridade: 'Normal' }, inicial: { avisado: false },
  validar: validarDataHoraPrioridade,
  editaveis: { avisado: (v) => typeof v === 'boolean' }
});

registrarCrud({
  rota: 'disciplinas', arquivo: 'disciplinas.json',
  campos: ['disciplina', 'tema', 'conteudo'],
  obrigatorios: ['tema', 'conteudo'], mensagem: 'Tema e conteúdo são obrigatórios.'
});

registrarCrud({
  rota: 'desempenho', arquivo: 'desempenho.json',
  campos: ['disciplina', 'avaliacao', 'nota'],
  obrigatorios: ['avaliacao', 'nota'], mensagem: 'Avaliação e Nota válida são obrigatórias.',
  validar: (item) => {
    const nota = Number(item.nota);
    if (!Number.isFinite(nota) || nota < 0 || nota > 10) return 'A nota deve ser um número entre 0 e 10.';
    item.nota = nota;
    return null;
  }
});

// =================================================================
// 3. DASHBOARD (RESUMO GERAL)
// =================================================================
app.get('/api/dashboard/resumo', autenticar, (req, res) => {
  const meus = (arquivo) => lerDados(arquivo).filter((i) => String(i.usuarioId) === req.usuarioId);

  const atividades = meus('atividades.json');
  const pendentes = atividades
    .filter((a) => a.status !== 'Concluída')
    .sort((a, b) => `${a.data} ${a.hora || '00:00'}`.localeCompare(`${b.data} ${b.hora || '00:00'}`));

  res.json({
    totalAtividades: atividades.length,
    atividadesPendentes: pendentes.length,
    totalProvas: meus('provas.json').length,
    totalAlarmes: meus('alarmes.json').length,
    totalDisciplinas: meus('disciplinas.json').length,
    proximasAtividades: pendentes.slice(0, 4)
  });
});

// =================================================================
// 404 DA API E TRATAMENTO DE ERROS
// =================================================================
app.use('/api', (req, res) => res.status(404).json({ erro: 'Rota não encontrada.' }));

app.use((err, req, res, next) => {
  if (err.type === 'entity.parse.failed') return res.status(400).json({ erro: 'JSON inválido.' });
  console.error(err);
  res.status(500).json({ erro: 'Erro interno do servidor.' });
});

app.listen(PORT, () => {
  console.log('=================================================');
  console.log(`🚀 Agenda Inteligente em: http://localhost:${PORT}`);
  console.log('=================================================');
});
