// =========================================================================
    // 1. MOTOR CRIPTOGRÁFICO SHA-256 SÍNCRONO (FIPS 180-4) + AUTOVERIFICAÇÃO
    // =========================================================================
    const STORAGE_KEY = 'sisdiarias_v12_db';
    const KNOWN_123456_HASH = '8d969eef6ecad3c29a3a629280e686cf0c3f5d5a86aff3ca12020c923adc6c92';
    let sha256SelfTestPassed = true;

    window.sha256Sync = function(ascii) {
      function rightRotate(value, amount) {
        return (value >>> amount) | (value << (32 - amount));
      }

      const mathPow = Math.pow;
      const maxWord = mathPow(2, 32);
      const lengthProperty = 'length';
      let i, j;
      let result = '';

      const words = [];
      const asciiBitLength = ascii[lengthProperty] * 8;

      let hash = window.sha256Sync.h = window.sha256Sync.h || [];
      const k = window.sha256Sync.k = window.sha256Sync.k || [];
      let primeCounter = k[lengthProperty];

      const isPrime = {};
      for (let candidate = 2; primeCounter < 64; candidate++) {
        if (!isPrime[candidate]) {
          for (i = 0; i < 313; i += candidate) {
            isPrime[i] = candidate;
          }
          hash[primeCounter] = (mathPow(candidate, 0.5) * maxWord) | 0;
          k[primeCounter++] = (mathPow(candidate, 1 / 3) * maxWord) | 0;
        }
      }

      ascii += '\x80';
      while (ascii[lengthProperty] % 64 - 56) ascii += '\x00';

      for (i = 0; i < ascii[lengthProperty]; i++) {
        j = ascii.charCodeAt(i);
        if (j >> 8) {
          const utf8 = unescape(encodeURIComponent(ascii));
          return window.sha256Sync(utf8);
        }
        words[i >> 2] |= j << ((3 - i) % 4) * 8;
      }
      words[words[lengthProperty]] = ((asciiBitLength / maxWord) | 0);
      words[words[lengthProperty]] = (asciiBitLength);

      for (j = 0; j < words[lengthProperty];) {
        const w = words.slice(j, j += 16);
        const oldHash = hash;
        hash = hash.slice(0, 8);

        for (i = 0; i < 64; i++) {
          const w15 = w[i - 15], w2 = w[i - 2];

          const a = hash[0], e = hash[4];
          const temp1 = hash[7]
            + (rightRotate(e, 6) ^ rightRotate(e, 11) ^ rightRotate(e, 25))
            + ((e & hash[5]) ^ ((~e) & hash[6]))
            + k[i]
            + (w[i] = (i < 16) ? w[i] : (
              w[i - 16]
              + (rightRotate(w15, 7) ^ rightRotate(w15, 18) ^ (w15 >>> 3))
              + w[i - 7]
              + (rightRotate(w2, 17) ^ rightRotate(w2, 19) ^ (w2 >>> 10))
            ) | 0);

          const temp2 = (rightRotate(a, 2) ^ rightRotate(a, 13) ^ rightRotate(a, 22))
            + ((a & hash[1]) ^ (a & hash[2]) ^ (hash[1] & hash[2]));

          hash = [(temp1 + temp2) | 0].concat(hash);
          hash[4] = (hash[4] + temp1) | 0;
        }

        for (i = 0; i < 8; i++) {
          hash[i] = (hash[i] + oldHash[i]) | 0;
        }
      }

      for (i = 0; i < 8; i++) {
        for (j = 3; j + 1; j--) {
          const b = (hash[i] >> (j * 8)) & 255;
          result += ((b < 16) ? 0 : '') + b.toString(16);
        }
      }
      return result.toLowerCase();
    };

    (function verifySha256SelfTest() {
      try {
        sha256SelfTestPassed = (window.sha256Sync('123456') === KNOWN_123456_HASH);
      } catch (e) {
        sha256SelfTestPassed = false;
      }
    })();

    window.generateHash = function(seedText) {
      return 'SHA256-' + window.sha256Sync(String(seedText || '') + '|' + Date.now()).slice(0, 32).toUpperCase();
    };

    window.onlyDigits = function(str) {
      return String(str || '').replace(/\D+/g, '');
    };

    // =========================================================================
    // 2. DEFINIÇÕES RBAC E CARREGAMENTO DOS DADOS DE EXEMPLO (./data/seed-data.json)
    // =========================================================================
    const SEED_DATA_URL = './data/seed-data.json';
    let EXTERNAL_SEED_DATA = null;

    const PERMISSION_DEFINITIONS = [
      { key: 'dashboard', label: 'Visualizar Dashboard Executivo & Indicadores' },
      { key: 'emitir_terceiros', label: 'Emitir Diárias para Outros Usuários Ativos' },
      { key: 'editar_id_viagem', label: 'Editar Manualmente o Identificador Único da Viagem' },
      { key: 'aprovar_diretoria', label: 'Autorizar / Rejeitar Pedidos (Nível Diretoria)' },
      { key: 'cancelar_diaria', label: 'Cancelar Solicitações de Diária (Com Justificativa e Senha)' },
      { key: 'ajustes_acesso', label: 'Acessar Tela Exclusiva de Devolução / Ressarcimento' },
      { key: 'ajustes_terceiros', label: 'Solicitar Devolução / Ressarcimento para Outros Colaboradores' },
      { key: 'ajustes_reincidencia', label: 'Solicitar Novo Ajuste em Viagem que Já Possui Pedido (Perfis Superiores)' },
      { key: 'relatorios', label: 'Acessar Relatórios por Período & Exportação CSV' },
      { key: 'historico_todos', label: 'Visualizar Histórico Geral e Filtrar por Colaborador' },
      { key: 'calendario_todos_setores', label: 'Visualizar Calendário de Todos os Setores' },
      { key: 'cadastros_base', label: 'Gerenciar Cadastros Base (Usuários, Municípios, Setores, Veículos)' },
      { key: 'config_combustivel', label: 'Configurar Valor Padrão de Abastecimento Extra' },
      { key: 'config_sistema', label: 'Administrar Identificador, RBAC, Identidade White-Label e Backup' }
    ];

    const DEFAULT_ROLE_PERMISSIONS = {
      administrador: {
        dashboard: true,
        emitir_terceiros: true,
        editar_id_viagem: true,
        aprovar_diretoria: true,
        cancelar_diaria: true,
        ajustes_acesso: true,
        ajustes_terceiros: true,
        ajustes_reincidencia: true,
        relatorios: true,
        historico_todos: true,
        calendario_todos_setores: true,
        cadastros_base: true,
        config_combustivel: true,
        config_sistema: true
      },
      gestor: {
        dashboard: true,
        emitir_terceiros: true,
        editar_id_viagem: false,
        aprovar_diretoria: false,
        cancelar_diaria: true,
        ajustes_acesso: true,
        ajustes_terceiros: true,
        ajustes_reincidencia: true,
        relatorios: true,
        historico_todos: true,
        calendario_todos_setores: true,
        cadastros_base: false,
        config_combustivel: true,
        config_sistema: false
      },
      diretoria: {
        dashboard: true,
        emitir_terceiros: false,
        editar_id_viagem: false,
        aprovar_diretoria: true,
        cancelar_diaria: true,
        ajustes_acesso: true,
        ajustes_terceiros: true,
        ajustes_reincidencia: true,
        relatorios: true,
        historico_todos: true,
        calendario_todos_setores: true,
        cadastros_base: false,
        config_combustivel: false,
        config_sistema: false
      },
      usuario: {
        dashboard: false,
        emitir_terceiros: false,
        editar_id_viagem: false,
        aprovar_diretoria: false,
        cancelar_diaria: true,
        ajustes_acesso: true,
        ajustes_terceiros: false,
        ajustes_reincidencia: false,
        relatorios: false,
        historico_todos: false,
        calendario_todos_setores: false,
        cadastros_base: false,
        config_combustivel: false,
        config_sistema: false
      }
    };

    window.createEmptyFallbackSeed = function() {
      return {
        systemConfig: {
          fuelQuotaDefaultValue: 100.00,
          fuelMaxQuotasPerTrip: 10,
          combustivelMinCotasJustificativa: 1,
          fuelRequireJustification: true,
          exibirDeslocamentoVeiculo: true,
          identifierRule: {
            prefix: 'DIA-',
            nextNumber: 1,
            digits: 4,
            suffix: '/{ANO}',
            zerarSequencialPorAno: true,
            ultimoAnoSequencial: new Date().getFullYear()
          },
          fuelHistory: [],
          brand: {
            systemName: 'SisDiárias',
            companyName: 'Companhia de Infraestrutura e Serviços de Alagoas S/A',
            cnpj: '12.345.678/0001-99',
            address: 'Av. Fernandes Lima, 1200 — Farol, Maceió/AL',
            contact: '(82) 3315-0000 • diarias@empresa.al.gov.br',
            primaryColor: '#1d4ed8',
            logoDataUrl: ''
          }
        },
        rolePermissions: JSON.parse(JSON.stringify(DEFAULT_ROLE_PERMISSIONS)),
        municipalities: [],
        sectors: [],
        vehicles: [],
        users: [],
        trips: [],
        adjustments: []
      };
    };

    window.loadExternalSeedData = async function() {
      if (EXTERNAL_SEED_DATA) return EXTERNAL_SEED_DATA;
      try {
        const resp = await fetch(SEED_DATA_URL, { cache: 'no-store' });
        if (!resp.ok) throw new Error('HTTP ' + resp.status);
        const parsed = await resp.json();
        if (parsed && typeof parsed === 'object') {
          EXTERNAL_SEED_DATA = parsed;
          return EXTERNAL_SEED_DATA;
        }
      } catch (e) {
        console.warn('Não foi possível carregar ./data/seed-data.json (sirva via servidor HTTP local, ex.: Live Server ou python -m http.server):', e);
      }
      return null;
    };

    window.cloneInitialSeedData = function() {
      const base = EXTERNAL_SEED_DATA
        ? JSON.parse(JSON.stringify(EXTERNAL_SEED_DATA))
        : window.createEmptyFallbackSeed();
      if (base.systemConfig && base.systemConfig.identifierRule) {
        base.systemConfig.identifierRule.ultimoAnoSequencial =
          base.systemConfig.identifierRule.ultimoAnoSequencial || new Date().getFullYear();
      }
      return base;
    };

    // =========================================================================
    // 3. ESTADO GLOBAL & PERSISTÊNCIA RESILIENTE (localStorage)
    // =========================================================================
    let systemConfig = {};
    let rolePermissions = {};
    let municipalities = [];
    let sectors = [];
    let vehicles = [];
    let users = [];
    let trips = [];
    let adjustments = [];

    let currentUser = null;
    let currentView = 'nova-solicitacao';
    let currentMasterDataTab = 'users';
    let masterDataSearchQuery = '';
    let currentSettingsTab = 'fuel';
    let currentHistoryPreset = 'ALL';
    let calendarMode = 'MONTH';
    let calendarRefDate = '2026-11-27';
    let calendarPrintOrientation = 'landscape';
    let editingTripId = null;
    let formSubmitMode = 'sign';
    let formAttachments = [];
    let adjustmentFormAttachments = [];
    let pendingAuthModalContext = null;
    let pendingDeleteContext = null;
    let currentBatchEntity = 'municipalities';

    window.normalizeUsersHashes = function(userList, seedUsers) {
      const fallbackHash = window.sha256Sync('123456');
      return (userList || []).map(u => {
        const seedMatch = (seedUsers || []).find(s => s.login === u.login || s.id === u.id);
        let h = String(u.senhaHash || '').trim().toLowerCase();
        if (!/^[0-9a-f]{64}$/.test(h)) {
          h = seedMatch?.senhaHash || fallbackHash;
        }
        return { ...u, senhaHash: h };
      });
    };

    window.applyStateObject = function(raw) {
      const seed = window.cloneInitialSeedData();
      const src = raw && typeof raw === 'object' ? raw : seed;

      systemConfig = {
        ...seed.systemConfig,
        ...(src.systemConfig || {}),
        identifierRule: {
          ...seed.systemConfig.identifierRule,
          ...((src.systemConfig && src.systemConfig.identifierRule) || {})
        },
        brand: {
          ...seed.systemConfig.brand,
          ...((src.systemConfig && src.systemConfig.brand) || {})
        },
        fuelHistory: Array.isArray(src.systemConfig && src.systemConfig.fuelHistory)
          ? src.systemConfig.fuelHistory
          : seed.systemConfig.fuelHistory
      };

      rolePermissions = {
        administrador: { ...DEFAULT_ROLE_PERMISSIONS.administrador, ...((src.rolePermissions && src.rolePermissions.administrador) || {}) },
        gestor: { ...DEFAULT_ROLE_PERMISSIONS.gestor, ...((src.rolePermissions && src.rolePermissions.gestor) || {}) },
        diretoria: { ...DEFAULT_ROLE_PERMISSIONS.diretoria, ...((src.rolePermissions && src.rolePermissions.diretoria) || {}) },
        usuario: { ...DEFAULT_ROLE_PERMISSIONS.usuario, ...((src.rolePermissions && src.rolePermissions.usuario) || {}) }
      };

      municipalities = Array.isArray(src.municipalities) && src.municipalities.length
        ? src.municipalities.map(m => ({
            id: m.id,
            nome: String(m.nome || '').toUpperCase(),
            meiaDiaria: Number(m.meiaDiaria ?? m.meia ?? 0),
            pernoite: Number(m.pernoite ?? 0),
            permitePernoite: m.permitePernoite !== false,
            ativo: m.ativo !== false
          }))
        : seed.municipalities;

      sectors = Array.isArray(src.sectors) && src.sectors.length ? src.sectors : seed.sectors;
      vehicles = Array.isArray(src.vehicles) && src.vehicles.length ? src.vehicles : seed.vehicles;
      users = window.normalizeUsersHashes(Array.isArray(src.users) && src.users.length ? src.users : seed.users, seed.users);
      trips = Array.isArray(src.trips) ? src.trips : seed.trips;
      adjustments = Array.isArray(src.adjustments) ? src.adjustments : seed.adjustments;
    };

    window.getSerializableState = function() {
      return {
        systemConfig,
        rolePermissions,
        municipalities,
        sectors,
        vehicles,
        users,
        trips,
        adjustments
      };
    };

    window.saveDB = function() {
      try {
        const dataToSave = window.getSerializableState();
        window.localStorage.setItem(STORAGE_KEY, JSON.stringify(dataToSave));
      } catch (e) {
        // Fallback silencioso em memória quando localStorage estiver bloqueado
      }
    };

    window.loadDB = function() {
      const seed = window.cloneInitialSeedData();
      try {
        const rawText = window.localStorage.getItem(STORAGE_KEY);
        if (!rawText) {
          window.applyStateObject(seed);
          window.saveDB();
          return;
        }
        const parsed = JSON.parse(rawText);
        window.applyStateObject(parsed);
        window.saveDB();
      } catch (e) {
        window.applyStateObject(seed);
      }
    };

    // =========================================================================
    // 4. UTILITÁRIOS GERAIS, FORMATAÇÃO E TOASTS
    // =========================================================================
    window.formatBRL = function(val) {
      const num = Number(val || 0);
      const absStr = Math.abs(num).toLocaleString('pt-BR', { minimumFractionDigits: 2, maximumFractionDigits: 2 });
      return (num < 0 ? '- R$ ' : 'R$ ') + absStr;
    };

    window.formatDateBR = function(iso) {
      if (!iso) return '-';
      const parts = String(iso).split('-');
      if (parts.length !== 3) return iso;
      return `${parts[2]}/${parts[1]}/${parts[0]}`;
    };

    window.toISODateLocal = function(dateObj) {
      const y = dateObj.getFullYear();
      const m = String(dateObj.getMonth() + 1).padStart(2, '0');
      const d = String(dateObj.getDate()).padStart(2, '0');
      return `${y}-${m}-${d}`;
    };

    window.parseISODateLocal = function(isoStr) {
      const p = String(isoStr || '').split('-');
      if (p.length === 3) {
        return new Date(Number(p[0]), Number(p[1]) - 1, Number(p[2]));
      }
      return new Date();
    };

    window.getRoleLabel = function(role) {
      const map = {
        administrador: 'Administrador',
        gestor: 'Gestor',
        diretoria: 'Diretoria',
        usuario: 'Usuário Comum'
      };
      return map[role] || role || 'Usuário';
    };

    window.getInitials = function(name) {
      const parts = String(name || 'US').trim().split(/\s+/);
      if (parts.length === 1) return parts[0].slice(0, 2).toUpperCase();
      return (parts[0][0] + parts[parts.length - 1][0]).toUpperCase();
    };

    window.hasPermission = function(permKey) {
      if (!currentUser) return false;
      const role = currentUser.nivelAcesso;
      return Boolean(rolePermissions[role] && rolePermissions[role][permKey]);
    };

    window.getEffectiveIdentifierRule = function(ruleObj, mutateIfYearChanged = false) {
      const nowYear = new Date().getFullYear();
      const r = {
        prefix: '',
        nextNumber: 1,
        digits: 4,
        suffix: '',
        zerarSequencialPorAno: true,
        ultimoAnoSequencial: nowYear,
        ...(ruleObj || {})
      };
      const lastYear = Number(r.ultimoAnoSequencial || nowYear);
      if (r.zerarSequencialPorAno !== false && nowYear !== lastYear) {
        r.nextNumber = 1;
        r.ultimoAnoSequencial = nowYear;
        if (mutateIfYearChanged && systemConfig.identifierRule) {
          systemConfig.identifierRule.nextNumber = 1;
          systemConfig.identifierRule.ultimoAnoSequencial = nowYear;
          window.saveDB();
        }
      }
      return r;
    };

    window.formatConfiguredIdentifier = function(ruleObj, checkYearReset = false) {
      const r = window.getEffectiveIdentifierRule(ruleObj, checkYearReset);
      const now = new Date();
      const ano = String(now.getFullYear());
      const mes = String(now.getMonth() + 1).padStart(2, '0');
      const seq = String(Math.max(1, Number(r.nextNumber || 1))).padStart(Math.max(1, Number(r.digits || 4)), '0');

      const replaceTokens = (txt) => String(txt || '')
        .replace(/\{ANO\}/gi, ano)
        .replace(/\{MES\}/gi, mes);

      return `${replaceTokens(r.prefix)}${seq}${replaceTokens(r.suffix)}`;
    };

    window.showToast = function(message, type = 'info') {
      const container = document.getElementById('toast-container');
      if (!container) return;
      const styles = {
        success: 'bg-emerald-900 text-white border-emerald-700',
        error: 'bg-rose-900 text-white border-rose-700',
        warning: 'bg-amber-900 text-white border-amber-700',
        info: 'bg-slate-900 text-white border-slate-700'
      };
      const el = document.createElement('div');
      el.className = `pointer-events-auto px-4 py-3 rounded-2xl border shadow-xl text-xs font-semibold flex items-center justify-between gap-3 ${styles[type] || styles.info}`;
      el.innerHTML = `<span>${message}</span><button type="button" onclick="this.parentElement.remove()" class="text-white/70 hover:text-white font-bold">✕</button>`;
      container.appendChild(el);
      setTimeout(() => {
        if (el.parentElement) el.remove();
      }, 4200);
    };

    // =========================================================================
    // 5. AUTENTICAÇÃO, SESSÃO, NAVEGAÇÃO E CONTROLE DE ACESSO (RBAC)
    // =========================================================================
    window.toggleLoginPasswordVisibility = function() {
      const inp = document.getElementById('login-password');
      const icon = document.getElementById('login-eye-icon');
      if (!inp) return;
      const isPass = inp.type === 'password';
      inp.type = isPass ? 'text' : 'password';
      if (icon) {
        icon.className = isPass ? 'fa-solid fa-eye-slash text-xs' : 'fa-solid fa-eye text-xs';
      }
    };

    window.showLoginError = function(msg) {
      const box = document.getElementById('login-error');
      if (!box) return;
      box.textContent = msg;
      box.classList.remove('hidden');
    };

    window.hideLoginError = function() {
      const box = document.getElementById('login-error');
      if (box) {
        box.textContent = '';
        box.classList.add('hidden');
      }
    };

    window.handleLoginSubmit = function(event) {
      if (event && event.preventDefault) event.preventDefault();
      window.hideLoginError();

      const rawId = String(document.getElementById('login-username')?.value || '').trim();
      const rawPass = String(document.getElementById('login-password')?.value || '');

      if (!rawId || !rawPass) {
        window.showLoginError('Informe seu login ou CPF e sua senha.');
        return;
      }

      if (!Array.isArray(users) || users.length === 0) {
        window.loadDB();
      }

      const idLower = rawId.toLowerCase();
      const idDigits = window.onlyDigits(rawId);

      const matchedUser = users.find(u => {
        const uLogin = String(u.login || '').trim().toLowerCase();
        const uEmail = String(u.email || '').trim().toLowerCase();
        const uCpfDigits = window.onlyDigits(u.cpf);
        return (
          uLogin === idLower ||
          uEmail === idLower ||
          (idDigits.length >= 6 && uCpfDigits === idDigits)
        );
      });

      if (!matchedUser) {
        window.showLoginError('Usuário ou CPF não encontrado na base do sistema.');
        return;
      }

      if (!matchedUser.ativo) {
        window.showLoginError('Este usuário está inativo. Contate o Administrador.');
        return;
      }

      const inputHash = window.sha256Sync(rawPass);
      let storedHash = String(matchedUser.senhaHash || '').trim().toLowerCase();

      if (!/^[0-9a-f]{64}$/.test(storedHash)) {
        storedHash = window.sha256Sync('123456');
        matchedUser.senhaHash = storedHash;
        window.saveDB();
      }

      if (inputHash !== storedHash) {
        window.showLoginError('Senha incorreta. Verifique e tente novamente.');
        return;
      }

      currentUser = matchedUser;
      const loginPassEl = document.getElementById('login-password');
      if (loginPassEl) loginPassEl.value = '';

      document.getElementById('auth-screen')?.classList.add('hidden');
      document.getElementById('app-shell')?.classList.remove('hidden');

      window.syncShellWithUserAndPermissions();
      const defaultView = window.hasPermission('dashboard') ? 'dashboard' : 'nova-solicitacao';
      if (defaultView === 'nova-solicitacao') {
        window.openNewTripForm();
      } else {
        window.navigateTo('dashboard');
      }
      window.showToast(`Bem-vindo(a), ${currentUser.nome}!`, 'success');
    };

    window.logout = function() {
      currentUser = null;
      editingTripId = null;
      pendingAuthModalContext = null;
      pendingDeleteContext = null;
      window.toggleMobileSidebar(false);

      document.getElementById('app-shell')?.classList.add('hidden');
      document.getElementById('auth-screen')?.classList.remove('hidden');

      const uInp = document.getElementById('login-username');
      const pInp = document.getElementById('login-password');
      if (uInp) uInp.value = '';
      if (pInp) {
        pInp.value = '';
        pInp.type = 'password';
      }
      window.hideLoginError();
      window.applyBrandTheme();
    };

    window.openCredentialsModal = function() {
      document.getElementById('credentials-modal')?.classList.remove('hidden');
    };

    window.closeCredentialsModal = function() {
      document.getElementById('credentials-modal')?.classList.add('hidden');
    };

    window.fillLoginUsernameOnly = function(loginVal) {
      const uInp = document.getElementById('login-username');
      const pInp = document.getElementById('login-password');
      if (uInp) uInp.value = loginVal;
      if (pInp) {
        pInp.value = '';
        pInp.focus();
      }
      window.hideLoginError();
      window.closeCredentialsModal();
      window.showToast(`Usuário "${loginVal}" preenchido. Digite a senha para entrar.`, 'info');
    };

    window.restoreDefaultCredentialsNow = function() {
      const seed = window.cloneInitialSeedData();
      users = window.normalizeUsersHashes(seed.users, seed.users);
      window.saveDB();
      if (currentUser) {
        const refreshed = users.find(u => u.id === currentUser.id || u.login === currentUser.login);
        if (refreshed) currentUser = refreshed;
      }
      window.showToast('Credenciais iniciais restauradas (senha padrão: 123456).', 'success');
    };

    window.toggleMobileSidebar = function(open) {
      const sb = document.getElementById('app-sidebar');
      const bd = document.getElementById('sidebar-backdrop');
      if (!sb || !bd) return;
      if (open) {
        sb.classList.remove('-translate-x-full');
        bd.classList.remove('hidden');
      } else {
        sb.classList.add('-translate-x-full');
        bd.classList.add('hidden');
      }
    };

    window.syncShellWithUserAndPermissions = function() {
      if (!currentUser) return;
      window.applyBrandTheme();

      const avatarEl = document.getElementById('topbar-user-avatar');
      const nameEl = document.getElementById('topbar-user-name');
      const roleEl = document.getElementById('topbar-user-role');
      const fuelEl = document.getElementById('header-fuel-rate');

      if (avatarEl) avatarEl.textContent = window.getInitials(currentUser.nome);
      if (nameEl) nameEl.textContent = currentUser.nome;
      if (roleEl) roleEl.textContent = window.getRoleLabel(currentUser.nivelAcesso);
      if (fuelEl) fuelEl.textContent = window.formatBRL(systemConfig.fuelQuotaDefaultValue);

      const pendingDirCount = trips.filter(t => t.status === 'AGUARDANDO_DIRETORIA').length;

      const navItems = [
        { id: 'dashboard', label: 'Dashboard', icon: 'fa-solid fa-gauge-high', visible: window.hasPermission('dashboard') },
        { id: 'nova-solicitacao', label: 'Nova Solicitação', icon: 'fa-solid fa-file-circle-plus', visible: true },
        { id: 'ajustes_valores', label: 'Devolução / Ressarcimento', icon: 'fa-solid fa-right-left', visible: window.hasPermission('ajustes_acesso') },
        {
          id: 'solicitacoes',
          label: window.hasPermission('aprovar_diretoria') ? 'Aprovação & Pedidos' : 'Minhas Solicitações',
          icon: 'fa-solid fa-list-check',
          badge: window.hasPermission('aprovar_diretoria') && pendingDirCount > 0 ? pendingDirCount : null,
          visible: true
        },
        { id: 'calendario', label: 'Calendário de Viagens', icon: 'fa-solid fa-calendar-days', visible: true },
        { id: 'historico', label: 'Histórico', icon: 'fa-solid fa-clock-rotate-left', visible: true },
        { id: 'relatorios', label: 'Relatórios', icon: 'fa-solid fa-chart-bar', visible: window.hasPermission('relatorios') },
        { id: 'cadastros', label: 'Cadastros Base', icon: 'fa-solid fa-database', visible: window.hasPermission('cadastros_base') },
        {
          id: 'configuracoes',
          label: 'Configurações',
          icon: 'fa-solid fa-gear',
          visible: window.hasPermission('config_sistema') || window.hasPermission('config_combustivel')
        }
      ].filter(item => item.visible);

      const navContainer = document.getElementById('sidebar-nav');
      if (navContainer) {
        navContainer.innerHTML = navItems.map(item => {
          const isActive = currentView === item.id;
          return `
            <button
              type="button"
              onclick="window.navigateTo('${item.id}'); window.toggleMobileSidebar(false);"
              class="w-full flex items-center justify-between gap-2 px-3.5 py-2.5 rounded-xl text-xs font-bold transition ${
                isActive
                  ? 'bg-brand text-white shadow-xs'
                  : 'text-slate-700 hover:bg-slate-100'
              }"
            >
              <span class="flex items-center gap-2.5 truncate">
                <i class="${item.icon} w-4 text-center shrink-0 ${isActive ? 'text-amber-300' : 'text-slate-400'}"></i>
                <span class="truncate">${item.label}</span>
              </span>
              ${item.badge ? `<span class="px-2 py-0.5 rounded-full text-[10px] font-extrabold ${isActive ? 'bg-amber-400 text-slate-950' : 'bg-amber-100 text-amber-900'}">${item.badge}</span>` : ''}
            </button>
          `;
        }).join('');
      }
    };

    window.navigateTo = function(viewId) {
      const allowedViewMap = {
        dashboard: window.hasPermission('dashboard'),
        'nova-solicitacao': true,
        ajustes_valores: window.hasPermission('ajustes_acesso'),
        solicitacoes: true,
        calendario: true,
        historico: true,
        relatorios: window.hasPermission('relatorios'),
        cadastros: window.hasPermission('cadastros_base'),
        configuracoes: window.hasPermission('config_sistema') || window.hasPermission('config_combustivel')
      };

      if (!allowedViewMap[viewId]) {
        window.showToast('Seu perfil não possui permissão para acessar esta seção.', 'warning');
        return;
      }

      currentView = viewId;
      window.syncShellWithUserAndPermissions();

      const viewIds = ['dashboard', 'nova-solicitacao', 'ajustes_valores', 'solicitacoes', 'calendario', 'historico', 'relatorios', 'cadastros', 'configuracoes'];
      viewIds.forEach(id => {
        document.getElementById(`view-${id}`)?.classList.toggle('hidden', id !== viewId);
      });

      const titles = {
        dashboard: ['Dashboard Executivo', 'Indicadores consolidados de diárias, combustível, devoluções e ressarcimentos'],
        'nova-solicitacao': ['Nova Solicitação de Diária', 'Roteiro de municípios de Alagoas, deslocamento e combustível extra'],
        ajustes_valores: ['Devolução ou Ressarcimento de Valores', 'Tela exclusiva para solicitação e controle de ressarcimentos (+) e devoluções (-)'],
        solicitacoes: ['Pedidos & Aprovações', 'Acompanhamento, assinatura eletrônica, autorização da diretoria e cancelamento'],
        calendario: ['Calendário de Viagens', 'Visualização mensal, semanal e por período com impressão oficial e escopo por setor'],
        historico: ['Histórico de Solicitações', 'Consulta de viagens por período, datas, status e trilha de auditoria'],
        relatorios: ['Relatórios por Período', 'Apuração por período e setor (exclui Canceladas e Rejeitadas dos custos)'],
        cadastros: ['Cadastros Base', 'Usuários & Bancos, Municípios de Alagoas, Setores, Veículos e Importação em Lote'],
        configuracoes: ['Configurações do Sistema', 'Parâmetros financeiros, identificador único, matriz RBAC, white-label e backup']
      };

      const [tMain, tSub] = titles[viewId] || ['SisDiárias', ''];
      const pTitle = document.getElementById('page-title');
      const pSub = document.getElementById('page-subtitle');
      if (pTitle) pTitle.textContent = tMain;
      if (pSub) pSub.textContent = tSub;

      if (viewId === 'dashboard') window.renderDashboard();
      if (viewId === 'ajustes_valores') window.initAdjustmentsView();
      if (viewId === 'solicitacoes') window.renderTripsList();
      if (viewId === 'calendario') window.initCalendarView();
      if (viewId === 'historico') window.initHistoryView();
      if (viewId === 'relatorios') window.renderReports();
      if (viewId === 'cadastros') window.renderMasterDataView();
      if (viewId === 'configuracoes') window.renderSettingsView();
    };

    // =========================================================================
    // 6. CÁLCULOS FINANCEIROS CONSOLIDADOS (VIAGEM + AJUSTES ATIVOS)
    // =========================================================================
    window.getTripActiveAdjustments = function(tripId) {
      return (adjustments || []).filter(a => a.tripId === tripId && a.status === 'ATIVO');
    };

    window.computeTripFinancials = function(trip) {
      let totalMeias = 0;
      let totalPernoites = 0;
      let diariasTotal = 0;

      (trip.destinations || []).forEach(d => {
        const mun = municipalities.find(m => m.id === d.munId);
        const qM = Number(d.qtdMeia || 0);
        const qP = Number(d.qtdPernoite || 0);
        totalMeias += qM;
        totalPernoites += qP;
        if (mun) {
          diariasTotal += (qM * Number(mun.meiaDiaria)) + (qP * Number(mun.pernoite));
        }
      });

      const fuelQuotas = Number(trip.fuelQuotas || 0);
      const unitFuel = Number(trip.fuelUnitValueApplied ?? systemConfig.fuelQuotaDefaultValue);
      const fuelTotal = fuelQuotas * unitFuel;
      const baseTripTotal = diariasTotal + fuelTotal;

      const tripAdjs = window.getTripActiveAdjustments(trip.id);
      let ressarcimentoTotal = 0;
      let devolucaoTotal = 0;

      tripAdjs.forEach(a => {
        const v = Math.max(0, Number(a.valor || 0));
        if (a.tipo === 'RESSARCIMENTO') ressarcimentoTotal += v;
        else if (a.tipo === 'DEVOLUCAO') devolucaoTotal += v;
      });

      const grandTotal = baseTripTotal + ressarcimentoTotal - devolucaoTotal;

      return {
        totalMeias,
        totalPernoites,
        diariasTotal,
        fuelQuotas,
        unitFuel,
        fuelTotal,
        baseTripTotal,
        activeAdjustments: tripAdjs,
        ressarcimentoTotal,
        devolucaoTotal,
        grandTotal
      };
    };

    window.isTripIncludedInCostSummary = function(trip) {
      return Boolean(trip && trip.status !== 'CANCELADA' && trip.status !== 'REJEITADA');
    };

    // =========================================================================
    // 7. DASHBOARD EXECUTIVO
    // =========================================================================
    window.renderDashboard = function() {
      let totalValidDiarias = 0;
      let totalValidFuel = 0;
      let totalRessarcimentos = 0;
      let countRessarcimentos = 0;
      let totalDevolucoes = 0;
      let countDevolucoes = 0;
      let totalValidNetCost = 0;
      let activeTripsCount = 0;

      const bySector = {};
      const byCity = {};
      const byStatus = { AUTORIZADA: 0, AGUARDANDO_DIRETORIA: 0, RASCUNHO: 0, CANCELADA: 0, REJEITADA: 0 };
      const validAdjustments = [];

      trips.forEach(t => {
        byStatus[t.status] = (byStatus[t.status] || 0) + 1;

        const fin = window.computeTripFinancials(t);
        const ben = users.find(u => u.id === t.beneficiaryId);
        const sec = ben?.setor || 'OUTROS';

        if (window.isTripIncludedInCostSummary(t)) {
          activeTripsCount++;
          totalValidDiarias += fin.diariasTotal;
          totalValidFuel += fin.fuelTotal;

          fin.activeAdjustments.forEach(adj => {
            if (adj.tipo === 'RESSARCIMENTO') {
              totalRessarcimentos += Number(adj.valor || 0);
              countRessarcimentos++;
            } else if (adj.tipo === 'DEVOLUCAO') {
              totalDevolucoes += Number(adj.valor || 0);
              countDevolucoes++;
            }
            validAdjustments.push({ adj, trip: t, ben });
          });

          totalValidNetCost += fin.grandTotal;
          bySector[sec] = (bySector[sec] || 0) + fin.grandTotal;

          (t.destinations || []).forEach(d => {
            const m = municipalities.find(x => x.id === d.munId);
            if (m) byCity[m.nome] = (byCity[m.nome] || 0) + 1;
          });
        }
      });

      document.getElementById('dashboard-kpis').innerHTML = `
        <div class="bg-white p-4 rounded-2xl border border-slate-200 shadow-xs">
          <span class="text-[10px] font-bold uppercase text-slate-400 block">Viagens Válidas</span>
          <strong class="text-xl font-extrabold text-slate-900 mt-1 block">${activeTripsCount}</strong>
          <span class="text-[11px] text-slate-500">De ${trips.length} registradas</span>
        </div>
        <div class="bg-white p-4 rounded-2xl border border-slate-200 shadow-xs">
          <span class="text-[10px] font-bold uppercase text-slate-400 block">Total Diárias</span>
          <strong class="text-xl font-extrabold text-slate-900 mt-1 block">${window.formatBRL(totalValidDiarias)}</strong>
          <span class="text-[11px] text-slate-500">Meias + Pernoites</span>
        </div>
        <div class="bg-white p-4 rounded-2xl border border-amber-200 bg-amber-50/40 shadow-xs">
          <span class="text-[10px] font-bold uppercase text-amber-800 block">Total Combustível</span>
          <strong class="text-xl font-extrabold text-amber-900 mt-1 block">${window.formatBRL(totalValidFuel)}</strong>
          <span class="text-[11px] text-amber-800/80">Abastecimento extra</span>
        </div>
        <div class="bg-white p-4 rounded-2xl border border-emerald-200 bg-emerald-50/40 shadow-xs">
          <span class="text-[10px] font-bold uppercase text-emerald-700 block">Ressarcimentos (+)</span>
          <strong class="text-xl font-extrabold text-emerald-800 mt-1 block">+ ${window.formatBRL(totalRessarcimentos)}</strong>
          <span class="text-[11px] text-emerald-700/80">${countRessarcimentos} pedido(s) ativo(s)</span>
        </div>
        <div class="bg-white p-4 rounded-2xl border border-rose-200 bg-rose-50/40 shadow-xs">
          <span class="text-[10px] font-bold uppercase text-rose-700 block">Devoluções (-)</span>
          <strong class="text-xl font-extrabold text-rose-800 mt-1 block">- ${window.formatBRL(totalDevolucoes)}</strong>
          <span class="text-[11px] text-rose-700/80">${countDevolucoes} pedido(s) ativo(s)</span>
        </div>
        <div class="bg-white p-4 rounded-2xl border border-brand-soft bg-brand-soft/40 shadow-xs">
          <span class="text-[10px] font-bold uppercase text-brand block">Total Geral Líquido</span>
          <strong class="text-xl font-extrabold text-brand mt-1 block">${window.formatBRL(totalValidNetCost)}</strong>
          <span class="text-[11px] text-slate-600">Exclui Cancel./Rejeit.</span>
        </div>
      `;

      const maxSecVal = Math.max(1, ...Object.values(bySector).map(v => Math.abs(v)));
      document.getElementById('dashboard-sector-bars').innerHTML = Object.entries(bySector)
        .sort((a, b) => b[1] - a[1])
        .map(([sec, val]) => {
          const pct = Math.max(4, Math.round((Math.abs(val) / maxSecVal) * 100));
          return `
            <div class="space-y-1">
              <div class="flex justify-between text-xs">
                <span class="font-bold text-slate-700">${sec}</span>
                <span class="font-extrabold text-slate-900">${window.formatBRL(val)}</span>
              </div>
              <div class="w-full h-2.5 rounded-full bg-slate-100 overflow-hidden">
                <div class="h-full bg-brand rounded-full" style="width: ${pct}%"></div>
              </div>
            </div>
          `;
        }).join('') || `<p class="text-xs text-slate-400">Sem dados financeiros válidos.</p>`;

      document.getElementById('dashboard-status-summary').innerHTML = `
        <div class="p-3 rounded-xl bg-emerald-50 border border-emerald-200 flex justify-between items-center text-xs"><span class="font-bold text-emerald-900">Autorizadas</span><strong>${byStatus.AUTORIZADA || 0}</strong></div>
        <div class="p-3 rounded-xl bg-amber-50 border border-amber-200 flex justify-between items-center text-xs"><span class="font-bold text-amber-900">Aguard. Diretoria</span><strong>${byStatus.AGUARDANDO_DIRETORIA || 0}</strong></div>
        <div class="p-3 rounded-xl bg-slate-50 border border-slate-200 flex justify-between items-center text-xs"><span class="font-bold text-slate-700">Rascunhos</span><strong>${byStatus.RASCUNHO || 0}</strong></div>
        <div class="p-3 rounded-xl bg-rose-50 border border-rose-200 flex justify-between items-center text-xs"><span class="font-bold text-rose-900">Cancel./Rejeit.</span><strong>${(byStatus.CANCELADA || 0) + (byStatus.REJEITADA || 0)}</strong></div>
      `;

      document.getElementById('dashboard-top-cities').innerHTML = `
        <div class="text-[11px] font-extrabold uppercase text-slate-400 pt-2">Municípios Mais Visitados</div>
        ${Object.entries(byCity).sort((a, b) => b[1] - a[1]).slice(0, 4).map(([city, qtd]) => `
          <div class="flex justify-between items-center text-xs py-1 border-b border-slate-100">
            <span class="font-semibold text-slate-700">${city}</span>
            <span class="font-bold text-brand">${qtd} viagem(ns)</span>
          </div>
        `).join('') || `<p class="text-xs text-slate-400">Nenhum destino registrado.</p>`}
      `;

      document.getElementById('dashboard-adjustments-list').innerHTML = validAdjustments.map(({ adj, trip, ben }) => {
        const isRessarc = adj.tipo === 'RESSARCIMENTO';
        return `
          <div onclick="window.openTripAuditModal('${trip.id}')" class="cursor-pointer p-3.5 rounded-xl border transition hover:shadow-xs ${
            isRessarc ? 'bg-emerald-50/50 border-emerald-200' : 'bg-rose-50/50 border-rose-200'
          }">
            <div class="flex items-center justify-between gap-2">
              <span class="font-mono font-extrabold text-xs text-slate-900">${adj.codigoAjuste} <span class="text-slate-400 font-normal">→</span> ${trip.codigo}</span>
              <span class="px-2 py-0.5 rounded-full text-[10px] font-extrabold ${
                isRessarc ? 'bg-emerald-100 text-emerald-800' : 'bg-rose-100 text-rose-800'
              }">${isRessarc ? `+ Ressarcimento ${window.formatBRL(adj.valor)}` : `- Devolução ${window.formatBRL(adj.valor)}`}</span>
            </div>
            <div class="text-xs font-bold text-slate-800 mt-1">${ben?.nome || '-'} <span class="font-normal text-slate-500">(${ben?.setor || '-'})</span></div>
            <div class="text-[11px] text-slate-600 mt-1 line-clamp-2">${adj.justificativa || 'Sem especificação.'}</div>
          </div>
        `;
      }).join('') || `<div class="col-span-full text-xs text-slate-400 italic">Nenhuma devolução ou ressarcimento ativo registrado até o momento.</div>`;

      document.getElementById('dashboard-recent-trips').innerHTML = trips.slice(0, 6).map(t => {
        const ben = users.find(u => u.id === t.beneficiaryId);
        const fin = window.computeTripFinancials(t);
        const adjBadges = [];
        if (fin.ressarcimentoTotal > 0) adjBadges.push(`<span class="px-2 py-0.5 rounded-full bg-emerald-100 text-emerald-800 text-[10px] font-extrabold">+ ${window.formatBRL(fin.ressarcimentoTotal)}</span>`);
        if (fin.devolucaoTotal > 0) adjBadges.push(`<span class="px-2 py-0.5 rounded-full bg-rose-100 text-rose-800 text-[10px] font-extrabold">- ${window.formatBRL(fin.devolucaoTotal)}</span>`);
        return `
          <tr class="hover:bg-slate-50">
            <td class="p-3 font-mono font-bold text-slate-900">${t.codigo}</td>
            <td class="p-3 font-semibold text-slate-700">${ben?.nome || '-'}</td>
            <td class="p-3 text-slate-600">${window.formatDateBR(t.startDate)} a ${window.formatDateBR(t.endDate)}</td>
            <td class="p-3 text-center space-x-1">${adjBadges.length ? adjBadges.join(' ') : '<span class="text-slate-400 text-[10px]">—</span>'}</td>
            <td class="p-3 text-right font-extrabold text-brand">${window.formatBRL(fin.grandTotal)}</td>
            <td class="p-3 text-center"><span class="px-2 py-0.5 rounded-full bg-slate-100 text-slate-800 text-[10px] font-extrabold">${t.status}</span></td>
          </tr>
        `;
      }).join('');
    };

    // =========================================================================
    // 8. FORMULÁRIO DE NOVA SOLICITAÇÃO / EDIÇÃO DE RASCUNHO
    // =========================================================================
    window.openNewTripForm = function(existingTrip = null) {
      editingTripId = existingTrip ? existingTrip.id : null;
      window.navigateTo('nova-solicitacao');

      const canEditId = window.hasPermission('editar_id_viagem');
      const canEmitOthers = window.hasPermission('emitir_terceiros');
      const notice = document.getElementById('form-role-notice');

      if (notice) {
        notice.className = 'mb-5 p-3.5 rounded-2xl border text-xs flex flex-wrap items-center justify-between gap-2 bg-blue-50/70 border-blue-200 text-blue-950';
        notice.innerHTML = `
          <div class="flex items-center gap-2">
            <i class="fa-solid fa-circle-info text-brand"></i>
            <span>Perfil ativo: <strong>${window.getRoleLabel(currentUser.nivelAcesso)}</strong> • ${
              canEmitOthers ? 'Autorizado a emitir diárias para qualquer colaborador ativo.' : 'Emissão vinculada ao próprio cadastro funcional.'
            }</span>
          </div>
          <span class="font-mono text-[11px] font-bold text-brand">${canEditId ? 'ID Editável' : 'ID Automático'}</span>
        `;
      }

      document.getElementById('editing-mode-pill')?.classList.toggle('hidden', !existingTrip);

      const idInput = document.getElementById('req-identifier');
      const idBadge = document.getElementById('id-field-badge');
      const idHint = document.getElementById('id-field-hint');
      if (idInput) {
        idInput.value = existingTrip ? existingTrip.codigo : window.formatConfiguredIdentifier(systemConfig.identifierRule, true);
        idInput.readOnly = !canEditId;
        if (canEditId) {
          idInput.className = 'w-full px-3.5 py-2.5 rounded-xl border border-slate-300 bg-white text-sm font-mono font-bold outline-none transition';
          if (idBadge) { idBadge.className = 'text-[10px] font-bold px-2 py-0.5 rounded-full bg-amber-100 text-amber-800'; idBadge.textContent = 'Editável (Admin)'; }
          if (idHint) idHint.textContent = 'Identificador gerado pela máscara; editável apenas por Administrador.';
        } else {
          idInput.className = 'w-full px-3.5 py-2.5 rounded-xl border border-slate-200 bg-slate-100 text-slate-700 text-sm font-mono font-bold outline-none cursor-not-allowed';
          if (idBadge) { idBadge.className = 'text-[10px] font-bold px-2 py-0.5 rounded-full bg-slate-200 text-slate-700'; idBadge.textContent = 'Automático'; }
          if (idHint) idHint.textContent = 'Gerado automaticamente conforme configuração do sistema.';
        }
      }

      const showVehicleSection = systemConfig.exibirDeslocamentoVeiculo !== false;
      document.getElementById('req-vehicle-section')?.classList.toggle('hidden', !showVehicleSection);
      document.getElementById('sum-box-transport-row')?.classList.toggle('hidden', !showVehicleSection);

      const activeVehicles = vehicles.filter(v => v.ativo || (existingTrip && v.id === existingTrip.vehicleId));
      const vehSelect = document.getElementById('req-vehicle-id');
      if (vehSelect) {
        vehSelect.innerHTML = activeVehicles.map(v =>
          `<option value="${v.id}">${v.marca} ${v.modelo} • Placa ${v.placa} (${v.combustivel})</option>`
        ).join('');
        if (existingTrip?.vehicleId) vehSelect.value = existingTrip.vehicleId;
      }

      const modeSelect = document.getElementById('req-transport-mode');
      if (modeSelect) {
        modeSelect.value = existingTrip && existingTrip.transportMode && existingTrip.transportMode !== 'Não informado'
          ? existingTrip.transportMode
          : 'Veículo Oficial';
      }

      const routeNoteEl = document.getElementById('req-route-note');
      if (routeNoteEl) routeNoteEl.value = existingTrip?.routeNote || '';
      if (showVehicleSection) window.onReqTransportModeChange();

      const benSelect = document.getElementById('req-beneficiary');
      const benBadge = document.getElementById('ben-field-badge');
      const benHint = document.getElementById('ben-field-hint');
      const activeUsers = users.filter(u => u.ativo || (existingTrip && u.id === existingTrip.beneficiaryId));

      if (benSelect) {
        if (canEmitOthers) {
          benSelect.innerHTML = activeUsers.map(u => `<option value="${u.id}">${u.nome} — ${u.setor}</option>`).join('');
          benSelect.disabled = false;
          benSelect.className = 'w-full px-3.5 py-2.5 rounded-xl border border-slate-300 bg-white text-sm font-semibold outline-none';
          if (benBadge) { benBadge.className = 'text-[10px] font-bold px-2 py-0.5 rounded-full bg-emerald-100 text-emerald-800'; benBadge.textContent = 'Seleção Liberada'; }
          if (benHint) benHint.textContent = 'Selecione qualquer colaborador ativo da empresa.';
        } else {
          benSelect.innerHTML = `<option value="${currentUser.id}">${currentUser.nome} — ${currentUser.setor}</option>`;
          benSelect.disabled = true;
          benSelect.className = 'w-full px-3.5 py-2.5 rounded-xl border border-slate-200 bg-slate-100 text-slate-700 text-sm font-semibold outline-none cursor-not-allowed';
          if (benBadge) { benBadge.className = 'text-[10px] font-bold px-2 py-0.5 rounded-full bg-slate-200 text-slate-700'; benBadge.textContent = 'Travado no Usuário'; }
          if (benHint) benHint.textContent = 'Emissão permitida exclusivamente para o próprio solicitante.';
        }
        benSelect.value = existingTrip ? existingTrip.beneficiaryId : currentUser.id;
      }
      window.onReqBeneficiaryChange();

      const todayISO = window.toISODateLocal(new Date());
      const startEl = document.getElementById('req-start-date');
      const endEl = document.getElementById('req-end-date');
      if (startEl) startEl.value = existingTrip ? existingTrip.startDate : todayISO;
      if (endEl) endEl.value = existingTrip ? existingTrip.endDate : todayISO;
      window.validateReqDates();

      const destContainer = document.getElementById('req-destinations-container');
      if (destContainer) {
        destContainer.innerHTML = '';
        if (existingTrip && existingTrip.destinations?.length) {
          existingTrip.destinations.forEach(d => window.addReqDestinationRow(d));
        } else {
          window.addReqDestinationRow();
        }
      }

      const fuelUnitBadge = document.getElementById('fuel-block-unit-badge');
      const fuelUnitDisp = document.getElementById('fuel-block-unit-display');
      if (fuelUnitBadge) fuelUnitBadge.textContent = window.formatBRL(systemConfig.fuelQuotaDefaultValue);
      if (fuelUnitDisp) fuelUnitDisp.textContent = window.formatBRL(systemConfig.fuelQuotaDefaultValue);

      const fuelInput = document.getElementById('req-fuel-quotas');
      if (fuelInput) {
        fuelInput.max = systemConfig.fuelMaxQuotasPerTrip;
        fuelInput.value = existingTrip ? existingTrip.fuelQuotas : 0;
      }
      const maxHint = document.getElementById('fuel-max-quotas-hint');
      if (maxHint) maxHint.textContent = `Limite máximo: ${systemConfig.fuelMaxQuotasPerTrip} cotas por viagem`;

      const fuelNoteEl = document.getElementById('req-fuel-note');
      if (fuelNoteEl) fuelNoteEl.value = existingTrip?.fuelNote || '';

      const justEl = document.getElementById('req-justification');
      if (justEl) justEl.value = existingTrip?.justification || '';
      window.updateReqJustCounter();

      formAttachments = existingTrip?.attachments ? JSON.parse(JSON.stringify(existingTrip.attachments)) : [];
      window.renderReqAttachments();

      window.recalculateRequestTotals();
    };

    window.onReqBeneficiaryChange = function() {
      const benId = document.getElementById('req-beneficiary')?.value;
      const ben = users.find(u => u.id === benId);
      const card = document.getElementById('req-beneficiary-bank-card');
      if (!ben || !card) return;
      card.innerHTML = `
        <div class="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs">
          <div>
            <span class="text-[10px] font-bold uppercase text-slate-400 block">CPF / Cargo</span>
            <span class="font-mono font-bold text-slate-800">${ben.cpf}</span> • <span class="text-slate-600">${ben.cargo || 'Colaborador'}</span>
          </div>
          <div>
            <span class="text-[10px] font-bold uppercase text-slate-400 block">Domicílio Bancário</span>
            <span class="font-bold text-slate-800">${ben.banco}</span> • Ag <span class="font-mono">${ben.agencia}</span> • Cc <span class="font-mono">${ben.conta}</span> (${ben.tipoConta})
          </div>
          <div>
            <span class="text-[10px] font-bold uppercase text-slate-400 block">Chave PIX (${ben.tipoChavePix})</span>
            <span class="font-mono font-bold text-brand">${ben.chavePix}</span>
          </div>
        </div>
      `;
      window.updateRequestSummary();
    };

    window.validateReqDates = function() {
      const s = document.getElementById('req-start-date')?.value || '';
      const e = document.getElementById('req-end-date')?.value || '';
      const box = document.getElementById('req-date-status');
      if (!s || !e) return true;
      if (e < s) {
        if (box) {
          box.className = 'px-3.5 py-2.5 rounded-xl border border-rose-300 bg-rose-50 text-rose-800 text-xs font-bold flex items-center gap-2';
          box.innerHTML = `<i class="fa-solid fa-circle-exclamation"></i><span>Retorno anterior à saída!</span>`;
        }
        return false;
      }
      const d1 = window.parseISODateLocal(s);
      const d2 = window.parseISODateLocal(e);
      const days = Math.round((d2 - d1) / 86400000) + 1;
      if (box) {
        box.className = 'px-3.5 py-2.5 rounded-xl border border-emerald-200 bg-emerald-50 text-emerald-800 text-xs font-bold flex items-center gap-2';
        box.innerHTML = `<i class="fa-solid fa-calendar-check"></i><span>Duração: ${days} dia(s)</span>`;
      }
      window.updateRequestSummary();
      return true;
    };

    window.addReqDestinationRow = function(preset = null) {
      const container = document.getElementById('req-destinations-container');
      if (!container) return;
      const activeMuns = municipalities.filter(m => m.ativo || (preset && m.id === preset.munId));
      const row = document.createElement('div');
      row.className = 'req-dest-row p-4 rounded-2xl border border-slate-200 bg-slate-50/70 grid grid-cols-1 md:grid-cols-12 gap-3 items-end';

      row.innerHTML = `
        <div class="md:col-span-5">
          <label class="block text-[10px] font-bold uppercase text-slate-600 mb-1">Município Destino (AL) *</label>
          <select onchange="window.recalculateRequestTotals()" class="dest-mun-select w-full px-3 py-2 rounded-xl border border-slate-300 bg-white text-xs font-bold">
            ${activeMuns.map(m => `<option value="${m.id}">${m.nome} (Meia ${window.formatBRL(m.meiaDiaria)} • Pernoite ${window.formatBRL(m.pernoite)})</option>`).join('')}
          </select>
        </div>
        <div class="md:col-span-2">
          <label class="block text-[10px] font-bold uppercase text-slate-600 mb-1">Meias Diárias (1x)</label>
          <input type="number" min="0" max="30" value="${preset ? preset.qtdMeia : 1}" oninput="window.recalculateRequestTotals()" class="dest-meia-input w-full px-3 py-2 rounded-xl border border-slate-300 bg-white text-xs font-extrabold text-center" />
        </div>
        <div class="md:col-span-2">
          <label class="block text-[10px] font-bold uppercase text-slate-600 mb-1">Pernoites (2x)</label>
          <input type="number" min="0" max="30" value="${preset ? preset.qtdPernoite : 0}" oninput="window.recalculateRequestTotals()" class="dest-pernoite-input w-full px-3 py-2 rounded-xl border border-slate-300 bg-white text-xs font-extrabold text-center" />
        </div>
        <div class="md:col-span-2 text-right">
          <span class="block text-[10px] font-bold uppercase text-slate-400">Subtotal Destino</span>
          <span class="dest-subtotal-label text-sm font-extrabold text-slate-900">R$ 0,00</span>
        </div>
        <div class="md:col-span-1 flex justify-end">
          <button type="button" onclick="window.removeReqDestinationRow(this)" title="Remover destino" class="p-2 rounded-xl border border-rose-200 bg-white hover:bg-rose-50 text-rose-600">
            <i class="fa-solid fa-trash-can"></i>
          </button>
        </div>
      `;

      container.appendChild(row);
      if (preset?.munId) row.querySelector('.dest-mun-select').value = preset.munId;
      window.recalculateRequestTotals();
    };

    window.removeReqDestinationRow = function(btn) {
      const rows = document.querySelectorAll('#req-destinations-container .req-dest-row');
      if (rows.length <= 1) {
        window.showToast('É obrigatório manter ao menos 1 município de destino.', 'warning');
        return;
      }
      btn.closest('.req-dest-row')?.remove();
      window.recalculateRequestTotals();
    };

    window.onReqTransportModeChange = function() {
      const mode = document.getElementById('req-transport-mode')?.value || 'Veículo Oficial';
      const isOfficial = mode === 'Veículo Oficial';
      document.getElementById('req-official-vehicle-group')?.classList.toggle('hidden', !isOfficial);
      document.getElementById('req-vehicle-specs')?.classList.toggle('hidden', !isOfficial);
      if (isOfficial) window.onReqVehicleChange();
      window.updateRequestSummary();
    };

    window.onReqVehicleChange = function() {
      const vehId = document.getElementById('req-vehicle-id')?.value;
      const veh = vehicles.find(v => v.id === vehId);
      const specs = document.getElementById('req-vehicle-specs');
      if (!veh || !specs) return;
      specs.innerHTML = `
        <div><span class="text-[10px] font-bold uppercase text-slate-400 block">Marca / Modelo</span><strong class="text-slate-800">${veh.marca} ${veh.modelo}</strong></div>
        <div><span class="text-[10px] font-bold uppercase text-slate-400 block">Placa</span><strong class="font-mono text-slate-800">${veh.placa}</strong></div>
        <div><span class="text-[10px] font-bold uppercase text-slate-400 block">Chassi</span><strong class="font-mono text-slate-700">${veh.chassi}</strong></div>
        <div><span class="text-[10px] font-bold uppercase text-slate-400 block">Combustível</span><strong class="text-brand">${veh.combustivel}</strong></div>
      `;
      window.updateRequestSummary();
    };

    window.recalculateRequestTotals = function() {
      let totalMeias = 0;
      let totalPernoites = 0;
      let diariasTotal = 0;

      document.querySelectorAll('#req-destinations-container .req-dest-row').forEach(row => {
        const munSelect = row.querySelector('.dest-mun-select');
        const meiaInput = row.querySelector('.dest-meia-input');
        const pernoiteInput = row.querySelector('.dest-pernoite-input');
        const subLabel = row.querySelector('.dest-subtotal-label');
        if (!munSelect || !meiaInput || !pernoiteInput) return;

        const mun = municipalities.find(m => m.id === munSelect.value);
        const qMeia = Math.max(0, Number(meiaInput.value || 0));

        if (mun && !mun.permitePernoite) {
          pernoiteInput.value = 0;
          pernoiteInput.disabled = true;
          pernoiteInput.title = 'Município de entorno sem pernoite permitido';
        } else {
          pernoiteInput.disabled = false;
          pernoiteInput.title = '';
        }

        const qPern = Math.max(0, Number(pernoiteInput.value || 0));
        const sub = mun ? (qMeia * Number(mun.meiaDiaria)) + (qPern * Number(mun.pernoite)) : 0;
        if (subLabel) subLabel.textContent = window.formatBRL(sub);

        totalMeias += qMeia;
        totalPernoites += qPern;
        diariasTotal += sub;
      });

      const fuelQuotas = Math.max(0, Number(document.getElementById('req-fuel-quotas')?.value || 0));
      const unitFuel = Number(systemConfig.fuelQuotaDefaultValue || 0);
      const fuelSubtotal = fuelQuotas * unitFuel;
      const grandTotal = diariasTotal + fuelSubtotal;

      const fuelSubEl = document.getElementById('fuel-block-subtotal');
      if (fuelSubEl) fuelSubEl.textContent = window.formatBRL(fuelSubtotal);

      const sumMeias = document.getElementById('sum-box-meias');
      const sumPern = document.getElementById('sum-box-pernoites');
      const sumDiar = document.getElementById('sum-box-diarias-val');
      const sumFuelQtd = document.getElementById('sum-box-fuel-qtd');
      const sumFuelVal = document.getElementById('sum-box-fuel-val');
      const totalValEl = document.getElementById('sum-box-total');
      if (sumMeias) sumMeias.textContent = `${totalMeias} un.`;
      if (sumPern) sumPern.textContent = `${totalPernoites} un.`;
      if (sumDiar) sumDiar.textContent = window.formatBRL(diariasTotal);
      if (sumFuelQtd) sumFuelQtd.textContent = String(fuelQuotas);
      if (sumFuelVal) sumFuelVal.textContent = window.formatBRL(fuelSubtotal);
      if (totalValEl) totalValEl.textContent = window.formatBRL(grandTotal);

      const minCotas = Number(systemConfig.combustivelMinCotasJustificativa ?? 1);
      const requiresFuelJust = Boolean(systemConfig.fuelRequireJustification) && minCotas > 0 && fuelQuotas >= minCotas;
      const noteBadge = document.getElementById('fuel-note-required-badge');
      const noteInput = document.getElementById('req-fuel-note');
      const ruleInfo = document.getElementById('fuel-justification-rule-info');

      if (noteBadge && noteInput) {
        if (requiresFuelJust) {
          noteBadge.className = 'text-[10px] font-extrabold px-2 py-0.5 rounded-full bg-rose-100 text-rose-800';
          noteBadge.textContent = 'Obrigatória';
          noteInput.required = true;
        } else {
          noteBadge.className = 'text-[10px] font-bold px-2 py-0.5 rounded-full bg-slate-100 text-slate-600';
          noteBadge.textContent = 'Opcional';
          noteInput.required = false;
        }
      }
      if (ruleInfo) {
        const spanEl = ruleInfo.querySelector('span');
        if (spanEl) {
          spanEl.textContent = Boolean(systemConfig.fuelRequireJustification) && minCotas > 0
            ? `Justificativa exigida a partir de ${minCotas} cota(s) de abastecimento extra.`
            : 'Justificativa de abastecimento extra configurada como opcional.';
        }
      }

      window.updateRequestSummary();
    };

    window.updateRequestSummary = function() {
      const code = document.getElementById('req-identifier')?.value || '-';
      const benId = document.getElementById('req-beneficiary')?.value;
      const ben = users.find(u => u.id === benId);
      const s = document.getElementById('req-start-date')?.value;
      const e = document.getElementById('req-end-date')?.value;
      const mode = document.getElementById('req-transport-mode')?.value || '-';

      const elCode = document.getElementById('sum-box-code');
      const elBen = document.getElementById('sum-box-ben');
      const elDates = document.getElementById('sum-box-dates');
      const elTrans = document.getElementById('sum-box-transport');
      if (elCode) elCode.textContent = code;
      if (elBen) elBen.textContent = ben ? ben.nome : '-';
      if (elDates) elDates.textContent = s && e ? `${window.formatDateBR(s)} a ${window.formatDateBR(e)}` : '-';
      if (elTrans) elTrans.textContent = mode;
    };

    window.updateReqJustCounter = function() {
      const len = (document.getElementById('req-justification')?.value || '').length;
      const counter = document.getElementById('req-just-counter');
      if (counter) counter.textContent = `${len} / 500`;
    };

    window.handleReqFileUpload = function(e) {
      const files = Array.from(e.target?.files || []);
      files.forEach(f => {
        const kb = Math.max(1, Math.round(f.size / 1024));
        formAttachments.push({ name: f.name, size: `${kb} KB`, type: f.type || 'application/octet-stream' });
      });
      if (e.target) e.target.value = '';
      window.renderReqAttachments();
    };

    window.renderReqAttachments = function() {
      const box = document.getElementById('req-attachments-list');
      if (!box) return;
      box.innerHTML = formAttachments.map((att, idx) => `
        <div class="flex items-center justify-between p-2.5 rounded-xl bg-slate-50 border border-slate-200 text-xs">
          <div class="truncate pr-2">
            <div class="font-bold text-slate-800 truncate">${att.name}</div>
            <div class="text-[10px] text-slate-500">${att.size}</div>
          </div>
          <button type="button" onclick="formAttachments.splice(${idx}, 1); window.renderReqAttachments();" class="text-rose-600 hover:text-rose-800 font-bold px-1.5">✕</button>
        </div>
      `).join('');
    };

    window.setFormSubmitMode = function(mode) {
      formSubmitMode = mode;
    };

    window.handleTripFormSubmit = function(e) {
      if (e && e.preventDefault) e.preventDefault();
      if (!window.validateReqDates()) {
        window.showToast('A data de retorno não pode ser anterior à saída.', 'error');
        return;
      }

      const destinations = [];
      let totalUnits = 0;
      document.querySelectorAll('#req-destinations-container .req-dest-row').forEach(row => {
        const munId = row.querySelector('.dest-mun-select')?.value || '';
        const qtdMeia = Math.max(0, Number(row.querySelector('.dest-meia-input')?.value || 0));
        const qtdPernoite = Math.max(0, Number(row.querySelector('.dest-pernoite-input')?.value || 0));
        totalUnits += qtdMeia + qtdPernoite;
        destinations.push({ munId, qtdMeia, qtdPernoite });
      });

      if (totalUnits <= 0) {
        window.showToast('Informe ao menos 1 meia diária ou 1 pernoite no roteiro.', 'error');
        return;
      }

      const fuelQuotas = Math.max(0, Number(document.getElementById('req-fuel-quotas')?.value || 0));
      const fuelNote = String(document.getElementById('req-fuel-note')?.value || '').trim();
      const minCotas = Number(systemConfig.combustivelMinCotasJustificativa ?? 1);
      if (Boolean(systemConfig.fuelRequireJustification) && minCotas > 0 && fuelQuotas >= minCotas && !fuelNote) {
        window.showToast(`Informe a justificativa de combustível extra (exigida a partir de ${minCotas} cota(s)).`, 'error');
        return;
      }

      const showVehicleSection = systemConfig.exibirDeslocamentoVeiculo !== false;
      const selectedTransportMode = showVehicleSection ? (document.getElementById('req-transport-mode')?.value || 'Veículo Oficial') : 'Não informado';
      const selectedVehicleId = showVehicleSection && selectedTransportMode === 'Veículo Oficial'
        ? (document.getElementById('req-vehicle-id')?.value || '')
        : '';
      const selectedRouteNote = showVehicleSection ? String(document.getElementById('req-route-note')?.value || '').trim() : '';

      const tripData = {
        id: editingTripId || 'trip-' + Date.now(),
        codigo: String(document.getElementById('req-identifier')?.value || '').trim(),
        beneficiaryId: document.getElementById('req-beneficiary')?.value || currentUser.id,
        creatorId: currentUser.id,
        startDate: document.getElementById('req-start-date')?.value || window.toISODateLocal(new Date()),
        endDate: document.getElementById('req-end-date')?.value || window.toISODateLocal(new Date()),
        createdAt: editingTripId
          ? (trips.find(t => t.id === editingTripId)?.createdAt || new Date().toLocaleString('pt-BR'))
          : new Date().toLocaleString('pt-BR'),
        destinations,
        transportMode: selectedTransportMode,
        vehicleId: selectedVehicleId,
        routeNote: selectedRouteNote,
        fuelQuotas,
        fuelUnitValueApplied: Number(systemConfig.fuelQuotaDefaultValue || 0),
        fuelNote,
        justification: String(document.getElementById('req-justification')?.value || '').trim(),
        attachments: [...formAttachments],
        status: 'RASCUNHO',
        requesterSignature: null,
        directorApproval: null,
        cancellation: null
      };

      const isNewRecord = !editingTripId;

      if (formSubmitMode === 'draft') {
        window.upsertTrip(tripData, isNewRecord);
        window.showToast(`Solicitação ${tripData.codigo} salva como rascunho.`, 'info');
        window.navigateTo('solicitacoes');
      } else {
        const fin = window.computeTripFinancials(tripData);
        const ben = users.find(u => u.id === tripData.beneficiaryId);
        window.openAuthActionModal({
          action: 'SIGN_REQUESTER',
          tripPayload: tripData,
          incrementIdentifierSequence: isNewRecord,
          title: 'Assinatura Eletrônica do Solicitante',
          summaryHtml: `
            <div><strong>Identificador:</strong> ${tripData.codigo}</div>
            <div><strong>Beneficiário:</strong> ${ben?.nome || '-'}</div>
            <div><strong>Valor Base da Viagem:</strong> ${window.formatBRL(fin.baseTripTotal)}</div>
          `,
          requireReason: false,
          btnLabel: 'Assinar e Enviar à Diretoria'
        });
      }
    };

    window.upsertTrip = function(tripObj, incrementSeq = false) {
      const idx = trips.findIndex(t => t.id === tripObj.id);
      if (idx >= 0) {
        trips[idx] = tripObj;
      } else {
        trips.unshift(tripObj);
        if (incrementSeq) {
          const effectiveRule = window.getEffectiveIdentifierRule(systemConfig.identifierRule, false);
          systemConfig.identifierRule.nextNumber = Number(effectiveRule.nextNumber || 1) + 1;
          systemConfig.identifierRule.ultimoAnoSequencial = new Date().getFullYear();
        }
      }
      editingTripId = null;
      window.saveDB();
    };

    // =========================================================================
    // 9. TELA EXCLUSIVA: DEVOLUÇÃO OU RESSARCIMENTO DE VALORES
    // =========================================================================
    window.isTripEligibleForAdjustment = function(trip) {
      if (!trip) return false;
      return trip.status === 'AGUARDANDO_DIRETORIA' || trip.status === 'AUTORIZADA';
    };

    window.initAdjustmentsView = function() {
      const canThirdParty = window.hasPermission('ajustes_terceiros');
      const canReincidencia = window.hasPermission('ajustes_reincidencia');

      const banner = document.getElementById('adj-role-banner');
      if (banner) {
        banner.className = 'p-4 rounded-2xl border text-xs flex flex-wrap items-center justify-between gap-3 bg-indigo-50/75 border-indigo-200 text-indigo-950';
        banner.innerHTML = `
          <div class="flex items-start gap-2.5">
            <i class="fa-solid fa-shield-halved text-indigo-600 mt-0.5"></i>
            <div>
              <div class="font-extrabold">Regras de Elegibilidade & Alçada (${window.getRoleLabel(currentUser.nivelAcesso)})</div>
              <div class="text-[11px] text-indigo-900 mt-0.5">
                • Somente viagens <strong>Aguardando Diretoria</strong> ou <strong>Autorizadas</strong> aceitam devolução/ressarcimento (Canceladas, Rejeitadas e Rascunhos são bloqueadas).<br/>
                • ${canThirdParty ? 'Seu perfil pode solicitar para <strong>qualquer colaborador ativo</strong>.' : 'Você pode solicitar apenas para viagens em que <strong>você é o beneficiário</strong>.'}<br/>
                • ${canReincidencia ? 'Seu perfil possui <strong>alçada superior</strong> para registrar pedidos complementares em viagens que já possuem solicitação anterior.' : 'Caso a viagem já possua um pedido de devolução/ressarcimento ativo, <strong>apenas perfis superiores</strong> podem registrar novo pedido.'}
              </div>
            </div>
          </div>
          <div class="flex flex-wrap gap-1.5">
            <span class="px-2.5 py-1 rounded-full text-[10px] font-extrabold ${canThirdParty ? 'bg-emerald-100 text-emerald-800' : 'bg-slate-200 text-slate-700'}">
              ${canThirdParty ? 'Terceiros: Liberado' : 'Terceiros: Somente Próprio'}
            </span>
            <span class="px-2.5 py-1 rounded-full text-[10px] font-extrabold ${canReincidencia ? 'bg-amber-100 text-amber-900' : 'bg-slate-200 text-slate-700'}">
              ${canReincidencia ? 'Reincidência: Perfil Superior' : 'Reincidência: Bloqueada'}
            </span>
          </div>
        `;
      }

      const benSelect = document.getElementById('adj-beneficiary-select');
      const benBadge = document.getElementById('adj-ben-scope-badge');
      const benHint = document.getElementById('adj-ben-hint');

      if (benSelect) {
        if (canThirdParty) {
          const activeUsers = users.filter(u => u.ativo);
          benSelect.innerHTML = `
            <option value="ALL_ACTIVE">Todos os Beneficiários Ativos</option>
            ${activeUsers.map(u => `<option value="${u.id}">${u.nome} — ${u.setor}</option>`).join('')}
          `;
          benSelect.disabled = false;
          benSelect.className = 'w-full px-3.5 py-2.5 rounded-xl border border-slate-300 bg-white text-sm font-semibold outline-none focus:border-indigo-500';
          benSelect.value = 'ALL_ACTIVE';
          if (benBadge) {
            benBadge.className = 'text-[10px] font-bold px-2 py-0.5 rounded-full bg-emerald-100 text-emerald-800';
            benBadge.textContent = 'Terceiros Liberado';
          }
          if (benHint) benHint.textContent = 'Filtre por um funcionário específico ou visualize todas as viagens elegíveis.';
        } else {
          benSelect.innerHTML = `<option value="${currentUser.id}">${currentUser.nome} — ${currentUser.setor}</option>`;
          benSelect.disabled = true;
          benSelect.value = currentUser.id;
          benSelect.className = 'w-full px-3.5 py-2.5 rounded-xl border border-slate-200 bg-slate-100 text-slate-700 text-sm font-semibold outline-none cursor-not-allowed';
          if (benBadge) {
            benBadge.className = 'text-[10px] font-bold px-2 py-0.5 rounded-full bg-slate-200 text-slate-700';
            benBadge.textContent = 'Beneficiário Logado';
          }
          if (benHint) benHint.textContent = 'Listando apenas viagens em que você consta como beneficiário.';
        }
      }

      adjustmentFormAttachments = [];
      window.renderAdjustmentAttachments();
      const amountInp = document.getElementById('adj-amount-input');
      const reasonTxt = document.getElementById('adj-reason-textarea');
      if (amountInp) amountInp.value = '';
      if (reasonTxt) reasonTxt.value = '';
      window.updateAdjustmentReasonCounter();
      window.onAdjustmentOpTypeChange();
      window.onAdjustmentBeneficiaryChange();
      window.renderAdjustmentsKPIsAndTable();
    };

    window.onAdjustmentBeneficiaryChange = function() {
      const canThirdParty = window.hasPermission('ajustes_terceiros');
      const canReincidencia = window.hasPermission('ajustes_reincidencia');
      const selectedBen = canThirdParty
        ? (document.getElementById('adj-beneficiary-select')?.value || 'ALL_ACTIVE')
        : currentUser.id;

      const eligibleTrips = trips.filter(t => {
        if (!window.isTripEligibleForAdjustment(t)) return false;
        if (!canThirdParty) {
          return t.beneficiaryId === currentUser.id;
        }
        if (selectedBen !== 'ALL_ACTIVE') {
          return t.beneficiaryId === selectedBen;
        }
        return true;
      });

      const tripSelect = document.getElementById('adj-trip-select');
      const countBadge = document.getElementById('adj-trip-eligible-count');
      if (countBadge) countBadge.textContent = `${eligibleTrips.length} elegível(is)`;

      if (tripSelect) {
        if (eligibleTrips.length === 0) {
          tripSelect.innerHTML = `<option value="">Nenhuma viagem elegível encontrada (somente Autorizadas ou Aguardando Diretoria)</option>`;
        } else {
          tripSelect.innerHTML = eligibleTrips.map(t => {
            const ben = users.find(u => u.id === t.beneficiaryId);
            const fin = window.computeTripFinancials(t);
            const priorCount = fin.activeAdjustments.length;
            const lockedByReincidencia = priorCount > 0 && !canReincidencia;
            const destNames = (t.destinations || []).map(d => municipalities.find(m => m.id === d.munId)?.nome || '').filter(Boolean).join(', ');
            const suffixTag = priorCount > 0
              ? (lockedByReincidencia
                  ? ` [BLOQUEADA — Já possui ${priorCount} pedido(s); exclusivo perfis superiores]`
                  : ` [${priorCount} pedido(s) anterior(es) — Alçada Superior]`)
              : '';
            return `<option value="${t.id}" ${lockedByReincidencia ? 'disabled' : ''}>${t.codigo} • ${ben?.nome || '-'} • ${window.formatDateBR(t.startDate)} (${destNames}) • Base: ${window.formatBRL(fin.baseTripTotal)}${suffixTag}</option>`;
          }).join('');

          const firstEnabled = Array.from(tripSelect.options).find(opt => !opt.disabled);
          if (firstEnabled) tripSelect.value = firstEnabled.value;
        }
      }

      window.onAdjustmentTripChange();
    };

    window.onAdjustmentTripChange = function() {
      const tripId = document.getElementById('adj-trip-select')?.value;
      const card = document.getElementById('adj-selected-trip-card');
      const submitBtn = document.getElementById('adj-submit-btn');
      const trip = trips.find(t => t.id === tripId);

      if (!trip || !card) {
        if (card) card.classList.add('hidden');
        window.updateAdjustmentPreviewImpact();
        return;
      }

      const ben = users.find(u => u.id === trip.beneficiaryId);
      const fin = window.computeTripFinancials(trip);
      const priorAdjs = fin.activeAdjustments;
      const canReincidencia = window.hasPermission('ajustes_reincidencia');
      const isBlockedReincidencia = priorAdjs.length > 0 && !canReincidencia;

      if (submitBtn) {
        submitBtn.disabled = isBlockedReincidencia;
        submitBtn.className = isBlockedReincidencia
          ? 'px-6 py-3 rounded-xl bg-slate-300 text-slate-600 text-xs sm:text-sm font-bold cursor-not-allowed flex items-center gap-2'
          : 'px-6 py-3 rounded-xl bg-brand hover:bg-brand-dark text-white text-xs sm:text-sm font-bold shadow-md transition flex items-center gap-2';
      }

      const destNames = (trip.destinations || []).map(d => {
        const m = municipalities.find(x => x.id === d.munId);
        return `${m?.nome || '-'} (${d.qtdMeia}M / ${d.qtdPernoite}P)`;
      }).join(' • ');

      card.classList.remove('hidden');
      card.innerHTML = `
        <div class="flex flex-wrap items-center justify-between gap-2 pb-2 border-b border-slate-200">
          <div>
            <span class="font-mono font-extrabold text-sm text-slate-900">${trip.codigo}</span>
            <span class="ml-2 px-2 py-0.5 rounded-full text-[10px] font-extrabold uppercase ${trip.status === 'AUTORIZADA' ? 'bg-emerald-100 text-emerald-800' : 'bg-amber-100 text-amber-900'}">${trip.status}</span>
          </div>
          <div class="text-xs font-bold text-slate-700">
            Valor Base: <strong class="text-slate-900">${window.formatBRL(fin.baseTripTotal)}</strong> • Saldo Líquido Atual: <strong class="text-brand">${window.formatBRL(fin.grandTotal)}</strong>
          </div>
        </div>
        <div class="grid grid-cols-1 sm:grid-cols-3 gap-2 text-xs">
          <div><span class="text-slate-400 block text-[10px] font-bold uppercase">Beneficiário</span><strong>${ben?.nome || '-'}</strong></div>
          <div><span class="text-slate-400 block text-[10px] font-bold uppercase">Período</span><strong>${window.formatDateBR(trip.startDate)} a ${window.formatDateBR(trip.endDate)}</strong></div>
          <div><span class="text-slate-400 block text-[10px] font-bold uppercase">Destinos</span><strong>${destNames}</strong></div>
        </div>
        ${priorAdjs.length > 0 ? `
          <div class="p-3 rounded-xl border ${isBlockedReincidencia ? 'bg-rose-50 border-rose-300 text-rose-900' : 'bg-amber-50 border-amber-300 text-amber-950'} space-y-1.5">
            <div class="font-extrabold flex items-center gap-1.5">
              <i class="fa-solid ${isBlockedReincidencia ? 'fa-ban text-rose-600' : 'fa-triangle-exclamation text-amber-600'}"></i>
              <span>${isBlockedReincidencia
                ? 'Bloqueado: Esta viagem já possui pedido de Devolução/Ressarcimento. Apenas perfis superiores podem solicitar novo ajuste.'
                : `Atenção (Perfil Superior): Esta viagem já possui ${priorAdjs.length} solicitação(ões) de Devolução/Ressarcimento ativa(s):`
              }</span>
            </div>
            <ul class="space-y-1 text-[11px] pl-5 list-disc">
              ${priorAdjs.map(a => `<li><strong>${a.codigoAjuste}</strong> — ${a.tipo === 'RESSARCIMENTO' ? `+ ${window.formatBRL(a.valor)} (Ressarcimento)` : `- ${window.formatBRL(a.valor)} (Devolução)`} por ${a.assinatura?.signerName || '-'} em ${a.criadoEm}</li>`).join('')}
            </ul>
          </div>
        ` : ''}
      `;

      window.updateAdjustmentPreviewImpact();
    };

    window.getSelectedAdjustmentOpType = function() {
      const el = document.querySelector('input[name="adj-op-type"]:checked');
      return el ? el.value : 'RESSARCIMENTO';
    };

    window.onAdjustmentOpTypeChange = function() {
      const opType = window.getSelectedAdjustmentOpType();
      const lbl = document.getElementById('adj-amount-label');
      if (lbl) {
        lbl.textContent = opType === 'RESSARCIMENTO'
          ? 'Valor do Ressarcimento (+ R$) *'
          : 'Valor da Devolução (- R$) *';
      }
      window.updateAdjustmentPreviewImpact();
    };

    window.updateAdjustmentPreviewImpact = function() {
      const box = document.getElementById('adj-impact-preview');
      if (!box) return;
      const tripId = document.getElementById('adj-trip-select')?.value;
      const trip = trips.find(t => t.id === tripId);
      const amount = Math.max(0, Number(document.getElementById('adj-amount-input')?.value || 0));
      const opType = window.getSelectedAdjustmentOpType();

      if (!trip) {
        box.textContent = 'Selecione uma viagem elegível para simular o saldo líquido.';
        return;
      }

      const fin = window.computeTripFinancials(trip);
      const projected = opType === 'RESSARCIMENTO'
        ? fin.grandTotal + amount
        : fin.grandTotal - amount;

      box.innerHTML = `
        <div>Saldo atual da viagem: <strong>${window.formatBRL(fin.grandTotal)}</strong></div>
        <div class="mt-0.5 ${opType === 'RESSARCIMENTO' ? 'text-emerald-800' : 'text-rose-800'}">
          Novo saldo líquido projetado: <strong>${window.formatBRL(projected)}</strong>
        </div>
      `;
    };

    window.updateAdjustmentReasonCounter = function() {
      const len = (document.getElementById('adj-reason-textarea')?.value || '').length;
      const el = document.getElementById('adj-reason-counter');
      if (el) el.textContent = `${len} / 400`;
    };

    window.handleAdjustmentFileUpload = function(e) {
      const files = Array.from(e.target?.files || []);
      files.forEach(f => {
        const kb = Math.max(1, Math.round(f.size / 1024));
        adjustmentFormAttachments.push({ name: f.name, size: `${kb} KB`, type: f.type || 'application/octet-stream' });
      });
      if (e.target) e.target.value = '';
      window.renderAdjustmentAttachments();
    };

    window.renderAdjustmentAttachments = function() {
      const box = document.getElementById('adj-attachments-list');
      if (!box) return;
      box.innerHTML = adjustmentFormAttachments.map((att, idx) => `
        <span class="inline-flex items-center gap-2 px-3 py-1.5 rounded-xl bg-slate-100 border border-slate-200 text-xs font-semibold text-slate-800">
          <i class="fa-solid fa-file-lines text-brand"></i>
          <span>${att.name} (${att.size})</span>
          <button type="button" onclick="adjustmentFormAttachments.splice(${idx}, 1); window.renderAdjustmentAttachments();" class="text-rose-600 hover:text-rose-800 font-bold">✕</button>
        </span>
      `).join('');
    };

    window.handleAdjustmentFormSubmit = function(e) {
      if (e && e.preventDefault) e.preventDefault();

      const tripId = document.getElementById('adj-trip-select')?.value;
      const trip = trips.find(t => t.id === tripId);

      if (!trip) {
        window.showToast('Selecione uma solicitação de viagem elegível.', 'error');
        return;
      }

      if (!window.isTripEligibleForAdjustment(trip)) {
        window.showToast('Solicitações Canceladas, Rejeitadas ou Rascunhos não permitem devolução ou ressarcimento.', 'error');
        return;
      }

      const canThirdParty = window.hasPermission('ajustes_terceiros');
      if (!canThirdParty && trip.beneficiaryId !== currentUser.id) {
        window.showToast('Seu perfil só pode solicitar devolução/ressarcimento para viagens em que você foi beneficiário.', 'error');
        return;
      }

      const priorAdjs = window.getTripActiveAdjustments(trip.id);
      const canReincidencia = window.hasPermission('ajustes_reincidencia');
      if (priorAdjs.length > 0 && !canReincidencia) {
        window.showToast('Esta viagem já possui pedido de devolução/ressarcimento. Apenas perfis superiores podem solicitar novamente.', 'error');
        return;
      }

      const tipo = window.getSelectedAdjustmentOpType();
      const valor = Number(document.getElementById('adj-amount-input')?.value || 0);
      const justificativa = String(document.getElementById('adj-reason-textarea')?.value || '').trim();

      if (!Number.isFinite(valor) || valor <= 0) {
        window.showToast('Informe um valor válido maior que R$ 0,00.', 'error');
        return;
      }

      if (!justificativa) {
        window.showToast('Informe a especificação/justificativa detalhada.', 'error');
        return;
      }

      const nextSeq = (adjustments.length + 1);
      const year = new Date().getFullYear();
      const codigoAjuste = `AJU-${String(nextSeq).padStart(4, '0')}/${year}`;
      const ben = users.find(u => u.id === trip.beneficiaryId);

      const adjPayload = {
        id: 'adj-' + Date.now(),
        codigoAjuste,
        tripId: trip.id,
        beneficiarioId: trip.beneficiaryId,
        solicitanteId: currentUser.id,
        tipo,
        valor,
        justificativa,
        anexos: [...adjustmentFormAttachments],
        status: 'ATIVO',
        criadoEm: new Date().toLocaleString('pt-BR'),
        assinatura: null,
        cancelamento: null
      };

      window.openAuthActionModal({
        action: 'SIGN_ADJUSTMENT',
        adjustmentPayload: adjPayload,
        title: `Assinatura Eletrônica — ${tipo === 'RESSARCIMENTO' ? 'Ressarcimento (+)' : 'Devolução (-)'}`,
        summaryHtml: `
          <div><strong>Protocolo Ajuste:</strong> ${codigoAjuste}</div>
          <div><strong>Viagem Vinculada:</strong> ${trip.codigo}</div>
          <div><strong>Beneficiário:</strong> ${ben?.nome || '-'}</div>
          <div><strong>Operação:</strong> ${tipo === 'RESSARCIMENTO' ? `+ Ressarcimento de ${window.formatBRL(valor)}` : `- Devolução de ${window.formatBRL(valor)}`}</div>
        `,
        requireReason: false,
        btnLabel: 'Assinar e Confirmar Solicitação'
      });
    };

    window.triggerCancelAdjustment = function(adjId) {
      const adj = adjustments.find(a => a.id === adjId);
      if (!adj) return;
      const trip = trips.find(t => t.id === adj.tripId);
      window.openAuthActionModal({
        action: 'CANCEL_ADJUSTMENT',
        adjustmentId: adj.id,
        title: 'Cancelar Pedido de Devolução / Ressarcimento',
        summaryHtml: `
          <div><strong>Protocolo:</strong> ${adj.codigoAjuste}</div>
          <div><strong>Viagem:</strong> ${trip?.codigo || '-'}</div>
          <div><strong>Valor:</strong> ${window.formatBRL(adj.valor)} (${adj.tipo})</div>
        `,
        requireReason: true,
        reasonLabel: 'Motivo do Cancelamento *',
        btnLabel: 'Confirmar Cancelamento'
      });
    };

    window.renderAdjustmentsKPIsAndTable = function() {
      const canThirdParty = window.hasPermission('ajustes_terceiros');
      const scopedList = adjustments.filter(a => canThirdParty || a.beneficiarioId === currentUser.id || a.solicitanteId === currentUser.id);

      let activeRessarcVal = 0;
      let activeRessarcCount = 0;
      let activeDevolVal = 0;
      let activeDevolCount = 0;

      scopedList.forEach(a => {
        const trip = trips.find(t => t.id === a.tripId);
        if (a.status === 'ATIVO' && window.isTripIncludedInCostSummary(trip)) {
          if (a.tipo === 'RESSARCIMENTO') {
            activeRessarcVal += Number(a.valor || 0);
            activeRessarcCount++;
          } else if (a.tipo === 'DEVOLUCAO') {
            activeDevolVal += Number(a.valor || 0);
            activeDevolCount++;
          }
        }
      });

      const kpiBox = document.getElementById('adj-kpi-cards');
      if (kpiBox) {
        kpiBox.innerHTML = `
          <div class="bg-white p-4 rounded-2xl border border-slate-200 shadow-xs">
            <span class="text-[10px] font-bold uppercase text-slate-400 block">Total de Solicitações</span>
            <strong class="text-xl font-extrabold text-slate-900 mt-1 block">${scopedList.length}</strong>
            <span class="text-[11px] text-slate-500">${canThirdParty ? 'Visão Geral da Empresa' : 'Suas Solicitações'}</span>
          </div>
          <div class="bg-white p-4 rounded-2xl border border-emerald-200 bg-emerald-50/40 shadow-xs">
            <span class="text-[10px] font-bold uppercase text-emerald-700 block">Ressarcimentos Ativos (+)</span>
            <strong class="text-xl font-extrabold text-emerald-800 mt-1 block">+ ${window.formatBRL(activeRessarcVal)}</strong>
            <span class="text-[11px] text-emerald-700/80">${activeRessarcCount} registro(s)</span>
          </div>
          <div class="bg-white p-4 rounded-2xl border border-rose-200 bg-rose-50/40 shadow-xs">
            <span class="text-[10px] font-bold uppercase text-rose-700 block">Devoluções Ativas (-)</span>
            <strong class="text-xl font-extrabold text-rose-800 mt-1 block">- ${window.formatBRL(activeDevolVal)}</strong>
            <span class="text-[11px] text-rose-700/80">${activeDevolCount} registro(s)</span>
          </div>
          <div class="bg-white p-4 rounded-2xl border border-indigo-200 bg-indigo-50/40 shadow-xs">
            <span class="text-[10px] font-bold uppercase text-indigo-800 block">Saldo Líquido Ajustes</span>
            <strong class="text-xl font-extrabold text-indigo-950 mt-1 block">${window.formatBRL(activeRessarcVal - activeDevolVal)}</strong>
            <span class="text-[11px] text-indigo-800/80">Impacto em Dashboard/Relatórios</span>
          </div>
        `;
      }

      const subEl = document.getElementById('adj-list-scope-subtitle');
      if (subEl) {
        subEl.textContent = canThirdParty
          ? 'Exibindo todos os pedidos de devolução e ressarcimento cadastrados na empresa.'
          : `Exibindo apenas os pedidos vinculados ao beneficiário ${currentUser.nome}.`;
      }

      window.renderAdjustmentsTable();
    };

    window.renderAdjustmentsTable = function() {
      const tbody = document.getElementById('adj-history-tbody');
      if (!tbody) return;

      const canThirdParty = window.hasPermission('ajustes_terceiros');
      const canReincidencia = window.hasPermission('ajustes_reincidencia');
      const fType = document.getElementById('adj-filter-type')?.value || 'ALL';
      const fStatus = document.getElementById('adj-filter-status')?.value || 'ATIVO';

      const list = adjustments.filter(a => {
        if (!canThirdParty && a.beneficiarioId !== currentUser.id && a.solicitanteId !== currentUser.id) return false;
        if (fType !== 'ALL' && a.tipo !== fType) return false;
        if (fStatus !== 'ALL' && a.status !== fStatus) return false;
        return true;
      });

      tbody.innerHTML = list.map(a => {
        const trip = trips.find(t => t.id === a.tripId);
        const ben = users.find(u => u.id === a.beneficiarioId);
        const isRessarc = a.tipo === 'RESSARCIMENTO';
        const isAtivo = a.status === 'ATIVO';

        return `
          <tr class="${isAtivo ? 'hover:bg-slate-50' : 'bg-rose-50/40 text-slate-400'}">
            <td class="p-3 font-mono font-bold text-slate-900">
              <div>${a.codigoAjuste}</div>
              <div class="text-[10px] font-normal text-slate-500">${a.criadoEm}</div>
            </td>
            <td class="p-3">
              <div class="font-mono font-bold text-brand">${trip?.codigo || '-'}</div>
              <div class="text-[10px] text-slate-500">${trip ? `${window.formatDateBR(trip.startDate)} • ${trip.status}` : ''}</div>
            </td>
            <td class="p-3">
              <div class="font-bold text-slate-800">${ben?.nome || '-'}</div>
              <div class="text-[10px] text-slate-500">${ben?.setor || '-'}</div>
            </td>
            <td class="p-3">
              <span class="px-2.5 py-0.5 rounded-full text-[10px] font-extrabold ${
                isRessarc ? 'bg-emerald-100 text-emerald-800' : 'bg-rose-100 text-rose-800'
              }">${isRessarc ? 'Ressarcimento (+)' : 'Devolução (-)'}</span>
            </td>
            <td class="p-3 text-right font-extrabold ${isRessarc ? 'text-emerald-700' : 'text-rose-700'} ${isAtivo ? '' : 'line-through'}">
              ${isRessarc ? `+ ${window.formatBRL(a.valor)}` : `- ${window.formatBRL(a.valor)}`}
            </td>
            <td class="p-3 max-w-xs">
              <div class="text-slate-700 line-clamp-2" title="${a.justificativa}">${a.justificativa}</div>
              ${(a.anexos && a.anexos.length > 0) ? `<div class="text-[10px] text-brand font-semibold mt-0.5"><i class="fa-solid fa-paperclip"></i> ${a.anexos.map(x => x.name).join(', ')}</div>` : ''}
            </td>
            <td class="p-3 text-center">
              <span class="px-2 py-0.5 rounded-full text-[10px] font-extrabold ${isAtivo ? 'bg-emerald-100 text-emerald-800' : 'bg-rose-100 text-rose-800'}">
                ${isAtivo ? 'ATIVO' : 'CANCELADO'}
              </span>
            </td>
            <td class="p-3 text-right whitespace-nowrap space-x-1">
              ${trip ? `<button type="button" onclick="window.openVoucherForTrip('${trip.id}')" class="px-2.5 py-1 rounded-lg border border-slate-300 hover:bg-white font-bold text-slate-700">Espelho</button>` : ''}
              ${isAtivo && canReincidencia ? `<button type="button" onclick="window.triggerCancelAdjustment('${a.id}')" class="px-2.5 py-1 rounded-lg border border-rose-200 bg-rose-50 hover:bg-rose-100 font-bold text-rose-700">Cancelar</button>` : ''}
            </td>
          </tr>
        `;
      }).join('') || `<tr><td colspan="8" class="p-6 text-center text-slate-400">Nenhum pedido de devolução ou ressarcimento encontrado.</td></tr>`;
    };

    // =========================================================================
    // 10. LISTA DE SOLICITAÇÕES, ASSINATURA, APROVAÇÃO E CANCELAMENTO
    // =========================================================================
    window.renderTripsList = function() {
      const container = document.getElementById('trips-cards-container');
      if (!container) return;
      const q = String(document.getElementById('filter-trips-search')?.value || '').toLowerCase();
      const statusFilter = document.getElementById('filter-trips-status')?.value || 'ALL';
      const canSeeAll = window.hasPermission('aprovar_diretoria') || window.hasPermission('historico_todos') || window.hasPermission('emitir_terceiros');

      const filtered = trips.filter(t => {
        if (!canSeeAll && t.beneficiaryId !== currentUser.id && t.creatorId !== currentUser.id) return false;
        if (statusFilter !== 'ALL' && t.status !== statusFilter) return false;
        if (q) {
          const ben = users.find(u => u.id === t.beneficiaryId);
          const destNames = (t.destinations || []).map(d => municipalities.find(m => m.id === d.munId)?.nome || '').join(' ');
          const hay = `${t.codigo} ${ben?.nome || ''} ${destNames}`.toLowerCase();
          if (!hay.includes(q)) return false;
        }
        return true;
      });

      const statusBadge = {
        RASCUNHO: ['Rascunho', 'bg-slate-100 text-slate-700'],
        AGUARDANDO_DIRETORIA: ['Aguardando Diretoria', 'bg-amber-100 text-amber-900'],
        AUTORIZADA: ['Autorizada', 'bg-emerald-100 text-emerald-900'],
        REJEITADA: ['Rejeitada', 'bg-rose-100 text-rose-900'],
        CANCELADA: ['Cancelada', 'bg-rose-50 text-rose-700 border border-rose-200']
      };

      container.innerHTML = filtered.map(t => {
        const ben = users.find(u => u.id === t.beneficiaryId);
        const fin = window.computeTripFinancials(t);
        const destSummary = (t.destinations || []).map(d => {
          const m = municipalities.find(x => x.id === d.munId);
          return `${m?.nome || '-'} (${d.qtdMeia}M / ${d.qtdPernoite}P)`;
        }).join(' • ');
        const [stLabel, stCls] = statusBadge[t.status] || [t.status, 'bg-slate-100 text-slate-700'];

        const adjChips = [];
        if (fin.ressarcimentoTotal > 0) adjChips.push(`<span class="px-2.5 py-0.5 rounded-full text-[10px] font-extrabold bg-emerald-100 text-emerald-800">+ Ressarcimento: ${window.formatBRL(fin.ressarcimentoTotal)}</span>`);
        if (fin.devolucaoTotal > 0) adjChips.push(`<span class="px-2.5 py-0.5 rounded-full text-[10px] font-extrabold bg-rose-100 text-rose-800">- Devolução: ${window.formatBRL(fin.devolucaoTotal)}</span>`);

        return `
          <div class="bg-white rounded-2xl border border-slate-200 p-5 shadow-xs space-y-4">
            <div class="flex flex-wrap items-start justify-between gap-3">
              <div>
                <div class="flex flex-wrap items-center gap-2">
                  <span class="font-mono font-extrabold text-sm text-slate-900">${t.codigo}</span>
                  <span class="px-2.5 py-0.5 rounded-full text-[10px] font-extrabold uppercase ${stCls}">${stLabel}</span>
                  ${adjChips.join(' ')}
                </div>
                <div class="text-xs text-slate-600 mt-1">
                  Beneficiário: <strong class="text-slate-900">${ben?.nome || '-'}</strong> (${ben?.setor || '-'}) • Período: <strong>${window.formatDateBR(t.startDate)} a ${window.formatDateBR(t.endDate)}</strong>
                </div>
              </div>
              <div class="text-right">
                <div class="text-[10px] font-bold uppercase text-slate-400">${fin.grandTotal < 0 ? 'Saldo a Restituir' : 'Total Líquido'}</div>
                <div class="text-lg font-extrabold ${fin.grandTotal < 0 ? 'text-rose-700' : 'text-brand'}">${window.formatBRL(fin.grandTotal)}</div>
                <div class="text-[11px] text-slate-500">Diárias: ${window.formatBRL(fin.diariasTotal)} + Comb.: ${window.formatBRL(fin.fuelTotal)}</div>
              </div>
            </div>

            <div class="p-3 rounded-xl bg-slate-50 border border-slate-200/80 text-xs text-slate-700 space-y-1">
              <div><strong>Roteiro:</strong> ${destSummary}</div>
              <div><strong>Justificativa:</strong> ${t.justification}</div>
              ${fin.activeAdjustments.map(a => `
                <div class="${a.tipo === 'RESSARCIMENTO' ? 'text-emerald-800' : 'text-rose-800'}">
                  <strong>[${a.codigoAjuste}] ${a.tipo === 'RESSARCIMENTO' ? 'Ressarcimento (+)' : 'Devolução (-)'}:</strong> ${window.formatBRL(a.valor)} — ${a.justificativa}
                </div>
              `).join('')}
              ${t.cancellation ? `<div class="text-rose-800 pt-1"><strong>Cancelada por ${t.cancellation.byName} em ${t.cancellation.timestamp}:</strong> ${t.cancellation.reason}</div>` : ''}
            </div>

            <div class="flex flex-wrap items-center justify-between gap-2 pt-1">
              <div class="flex flex-wrap items-center gap-2">
                <button type="button" onclick="window.openVoucherForTrip('${t.id}')" class="px-3.5 py-2 rounded-xl border border-slate-300 hover:bg-slate-50 text-xs font-bold text-slate-700 flex items-center gap-1.5">
                  <i class="fa-solid fa-print"></i> Espelho Oficial
                </button>
                <button type="button" onclick="window.openTripAuditModal('${t.id}')" class="px-3.5 py-2 rounded-xl border border-slate-300 hover:bg-slate-50 text-xs font-bold text-slate-700 flex items-center gap-1.5">
                  <i class="fa-solid fa-file-shield"></i> Auditoria
                </button>
              </div>

              <div class="flex flex-wrap items-center gap-2">
                ${t.status === 'RASCUNHO' ? `
                  <button type="button" onclick="window.editDraftTrip('${t.id}')" class="px-3.5 py-2 rounded-xl border border-blue-300 bg-blue-50 text-blue-800 text-xs font-bold">Editar</button>
                  <button type="button" onclick="window.triggerSignExistingDraft('${t.id}')" class="px-3.5 py-2 rounded-xl bg-brand text-white text-xs font-bold">Assinar e Enviar</button>
                ` : ''}

                ${t.status === 'AGUARDANDO_DIRETORIA' && window.hasPermission('aprovar_diretoria') ? `
                  <button type="button" onclick="window.triggerDirectorDecision('${t.id}', 'APPROVE')" class="px-3.5 py-2 rounded-xl bg-emerald-600 hover:bg-emerald-700 text-white text-xs font-bold">Autorizar (Diretoria)</button>
                  <button type="button" onclick="window.triggerDirectorDecision('${t.id}', 'REJECT')" class="px-3.5 py-2 rounded-xl bg-rose-600 hover:bg-rose-700 text-white text-xs font-bold">Rejeitar</button>
                ` : ''}

                ${t.status !== 'CANCELADA' && window.hasPermission('cancelar_diaria') ? `
                  <button type="button" onclick="window.triggerCancelTrip('${t.id}')" class="px-3.5 py-2 rounded-xl border border-rose-300 bg-rose-50 hover:bg-rose-100 text-rose-800 text-xs font-bold">Cancelar Diária</button>
                ` : ''}
              </div>
            </div>
          </div>
        `;
      }).join('') || `<div class="bg-white rounded-2xl border border-slate-200 p-8 text-center text-xs text-slate-500">Nenhuma solicitação encontrada para os filtros aplicados.</div>`;
    };

    window.editDraftTrip = function(tripId) {
      const t = trips.find(x => x.id === tripId);
      if (t) window.openNewTripForm(t);
    };

    window.triggerSignExistingDraft = function(tripId) {
      const t = trips.find(x => x.id === tripId);
      if (!t) return;
      const fin = window.computeTripFinancials(t);
      const ben = users.find(u => u.id === t.beneficiaryId);
      window.openAuthActionModal({
        action: 'SIGN_REQUESTER',
        tripPayload: t,
        incrementIdentifierSequence: false,
        title: 'Assinatura Eletrônica do Solicitante',
        summaryHtml: `<div><strong>Identificador:</strong> ${t.codigo}</div><div><strong>Beneficiário:</strong> ${ben?.nome || '-'}</div><div><strong>Valor Base:</strong> ${window.formatBRL(fin.baseTripTotal)}</div>`,
        requireReason: false,
        btnLabel: 'Assinar e Enviar à Diretoria'
      });
    };

    window.triggerDirectorDecision = function(tripId, mode) {
      const t = trips.find(x => x.id === tripId);
      if (!t) return;
      const fin = window.computeTripFinancials(t);
      const ben = users.find(u => u.id === t.beneficiaryId);
      window.openAuthActionModal({
        action: mode === 'APPROVE' ? 'DIRECTOR_APPROVE' : 'DIRECTOR_REJECT',
        tripId,
        title: mode === 'APPROVE' ? 'Autorização Eletrônica da Diretoria' : 'Rejeição pela Diretoria',
        summaryHtml: `<div><strong>Solicitação:</strong> ${t.codigo}</div><div><strong>Beneficiário:</strong> ${ben?.nome || '-'}</div><div><strong>Valor Líquido:</strong> ${window.formatBRL(fin.grandTotal)}</div>`,
        requireReason: mode === 'REJECT',
        reasonLabel: 'Motivo da Rejeição *',
        btnLabel: mode === 'APPROVE' ? 'Confirmar Autorização' : 'Confirmar Rejeição'
      });
    };

    window.triggerCancelTrip = function(tripId) {
      const t = trips.find(x => x.id === tripId);
      if (!t) return;
      window.openAuthActionModal({
        action: 'CANCEL_TRIP',
        tripId,
        title: 'Cancelamento de Solicitação de Diária',
        summaryHtml: `<div><strong>Solicitação:</strong> ${t.codigo}</div><div><strong>Status Atual:</strong> ${t.status}</div>`,
        requireReason: true,
        reasonLabel: 'Motivo do Cancelamento *',
        btnLabel: 'Confirmar Cancelamento'
      });
    };

    window.openAuthActionModal = function(ctx) {
      pendingAuthModalContext = ctx;
      const titleSpan = document.querySelector('#aam-title span');
      if (titleSpan) titleSpan.textContent = ctx.title;
      const sumEl = document.getElementById('aam-summary');
      if (sumEl) sumEl.innerHTML = ctx.summaryHtml;
      const passEl = document.getElementById('aam-password-input');
      const reasonEl = document.getElementById('aam-reason-input');
      if (passEl) passEl.value = '';
      if (reasonEl) reasonEl.value = '';

      const reasonGroup = document.getElementById('aam-reason-group');
      if (reasonGroup) {
        if (ctx.requireReason) {
          reasonGroup.classList.remove('hidden');
          const rLabel = document.getElementById('aam-reason-label');
          if (rLabel) rLabel.textContent = ctx.reasonLabel || 'Motivo *';
        } else {
          reasonGroup.classList.add('hidden');
        }
      }

      const btn = document.getElementById('aam-confirm-btn');
      if (btn) {
        btn.textContent = ctx.btnLabel || 'Confirmar';
        btn.className = ctx.action === 'CANCEL_TRIP' || ctx.action === 'DIRECTOR_REJECT' || ctx.action === 'CANCEL_ADJUSTMENT'
          ? 'px-4 py-2 rounded-xl bg-rose-600 hover:bg-rose-700 text-white font-bold'
          : 'px-4 py-2 rounded-xl bg-brand hover:bg-brand-dark text-white font-bold';
      }

      document.getElementById('auth-action-modal')?.classList.remove('hidden');
    };

    window.closeAuthActionModal = function() {
      pendingAuthModalContext = null;
      document.getElementById('auth-action-modal')?.classList.add('hidden');
    };

    window.confirmAuthAction = function() {
      const ctx = pendingAuthModalContext;
      if (!ctx) return;

      const pass = String(document.getElementById('aam-password-input')?.value || '');
      const reason = String(document.getElementById('aam-reason-input')?.value || '').trim();

      if (ctx.requireReason && !reason) {
        window.showToast('Informe o motivo detalhado para prosseguir.', 'error');
        return;
      }
      if (!pass) {
        window.showToast('Digite sua senha pessoal para validação eletrônica.', 'error');
        return;
      }

      const computedHash = window.sha256Sync(pass);
      const storedHash = String(currentUser.senhaHash || '').trim().toLowerCase();
      if (computedHash !== storedHash) {
        window.showToast('Senha pessoal inválida. Assinatura não autorizada.', 'error');
        return;
      }

      const nowStr = new Date().toLocaleString('pt-BR');

      if (ctx.action === 'SIGN_REQUESTER') {
        const tripObj = ctx.tripPayload;
        tripObj.status = 'AGUARDANDO_DIRETORIA';
        tripObj.requesterSignature = {
          signerName: currentUser.nome,
          signerCpf: currentUser.cpf,
          timestamp: nowStr,
          hash: window.generateHash(tripObj.codigo + currentUser.cpf + nowStr)
        };
        window.upsertTrip(tripObj, ctx.incrementIdentifierSequence);
        window.showToast(`Pedido ${tripObj.codigo} assinado e enviado à Diretoria!`, 'success');
        window.closeAuthActionModal();
        window.navigateTo('solicitacoes');
        return;
      }

      if (ctx.action === 'SIGN_ADJUSTMENT') {
        const adjObj = ctx.adjustmentPayload;
        adjObj.assinatura = {
          signerName: currentUser.nome,
          signerCpf: currentUser.cpf,
          timestamp: nowStr,
          hash: window.generateHash(adjObj.codigoAjuste + adjObj.tripId + currentUser.cpf + nowStr)
        };
        adjustments.unshift(adjObj);
        window.saveDB();
        window.showToast(`Solicitação ${adjObj.codigoAjuste} assinada e registrada com sucesso!`, 'success');
        window.closeAuthActionModal();
        window.initAdjustmentsView();
        return;
      }

      if (ctx.action === 'CANCEL_ADJUSTMENT') {
        const targetAdj = adjustments.find(a => a.id === ctx.adjustmentId);
        if (targetAdj) {
          targetAdj.status = 'CANCELADO';
          targetAdj.cancelamento = {
            byName: currentUser.nome,
            byCpf: currentUser.cpf,
            timestamp: nowStr,
            reason,
            hash: window.generateHash(targetAdj.codigoAjuste + 'CANCEL_ADJ' + currentUser.cpf + nowStr)
          };
          window.saveDB();
          window.showToast(`Ajuste ${targetAdj.codigoAjuste} cancelado com registro de auditoria.`, 'warning');
        }
        window.closeAuthActionModal();
        window.initAdjustmentsView();
        return;
      }

      const targetTrip = trips.find(x => x.id === ctx.tripId);
      if (!targetTrip) {
        window.closeAuthActionModal();
        return;
      }

      if (ctx.action === 'DIRECTOR_APPROVE' || ctx.action === 'DIRECTOR_REJECT') {
        const approved = ctx.action === 'DIRECTOR_APPROVE';
        targetTrip.status = approved ? 'AUTORIZADA' : 'REJEITADA';
        targetTrip.directorApproval = {
          approverName: currentUser.nome,
          approverCpf: currentUser.cpf,
          timestamp: nowStr,
          reason: approved ? '' : reason,
          hash: window.generateHash(targetTrip.codigo + currentUser.cpf + targetTrip.status + nowStr)
        };
        window.saveDB();
        window.showToast(`Solicitação ${targetTrip.codigo} ${approved ? 'autorizada' : 'rejeitada'} pela Diretoria.`, approved ? 'success' : 'warning');
      } else if (ctx.action === 'CANCEL_TRIP') {
        targetTrip.status = 'CANCELADA';
        targetTrip.cancellation = {
          byName: currentUser.nome,
          byCpf: currentUser.cpf,
          timestamp: nowStr,
          reason,
          hash: window.generateHash(targetTrip.codigo + 'CANCEL' + currentUser.cpf + nowStr)
        };
        window.saveDB();
        window.showToast(`Solicitação ${targetTrip.codigo} cancelada com registro de auditoria.`, 'warning');
      }

      window.closeAuthActionModal();
      window.syncShellWithUserAndPermissions();
      if (currentView === 'solicitacoes') window.renderTripsList();
      if (currentView === 'historico') window.renderHistoryView();
      if (currentView === 'calendario') window.renderCalendarView();
      if (currentView === 'relatorios') window.renderReports();
      if (currentView === 'dashboard') window.renderDashboard();
    };

    // =========================================================================
    // 11. CALENDÁRIO DE VIAGENS (MÊS / SEMANA / PERÍODO + IMPRESSÃO OFICIAL)
    // =========================================================================
    window.initCalendarView = function() {
      const canSeeAllSectors = window.hasPermission('calendario_todos_setores');
      const secWrap = document.getElementById('cal-sector-filter-wrapper');
      const secSelect = document.getElementById('cal-sector-filter');
      const statusCol = document.getElementById('cal-status-col');
      const badge = document.getElementById('cal-sector-scope-badge');

      if (canSeeAllSectors && secWrap && secSelect) {
        secWrap.classList.remove('hidden');
        if (statusCol) statusCol.className = 'md:col-span-3';
        const prev = secSelect.value || 'DEFAULT_SECTOR';
        const activeSectors = sectors.map(s => s.descricao);
        secSelect.innerHTML = `
          <option value="DEFAULT_SECTOR">Meu Setor Padrão (${currentUser.setor})</option>
          <option value="ALL_SECTORS">Todos os Setores da Empresa</option>
          ${activeSectors.map(sec => `<option value="${sec}">Setor: ${sec}</option>`).join('')}
        `;
        secSelect.value = prev;
      } else {
        if (secWrap) secWrap.classList.add('hidden');
        if (statusCol) statusCol.className = 'md:col-span-7';
        if (badge) badge.textContent = `Setor Padrão: ${currentUser.setor}`;
      }

      const pStart = document.getElementById('cal-period-start');
      const pEnd = document.getElementById('cal-period-end');
      if (pStart && pEnd && (!pStart.value || !pEnd.value)) {
        const ref = window.parseISODateLocal(calendarRefDate);
        pStart.value = window.toISODateLocal(new Date(ref.getFullYear(), ref.getMonth(), 1));
        pEnd.value = window.toISODateLocal(new Date(ref.getFullYear(), ref.getMonth() + 1, 0));
      }

      window.setCalendarViewMode(calendarMode);
    };

    window.setCalendarViewMode = function(mode) {
      calendarMode = mode;
      document.querySelectorAll('.cal-mode-btn').forEach(btn => {
        const active = btn.getAttribute('data-cal-mode') === mode;
        btn.className = `cal-mode-btn px-3.5 py-1.5 rounded-lg text-xs font-bold transition ${
          active ? 'bg-brand text-white shadow-2xs' : 'text-slate-700 hover:text-slate-900'
        }`;
      });

      document.getElementById('cal-nav-controls')?.classList.toggle('hidden', mode === 'PERIOD');
      document.getElementById('cal-period-inputs')?.classList.toggle('hidden', mode !== 'PERIOD');
      window.renderCalendarView();
    };

    window.navigateCalendarPeriod = function(delta) {
      const ref = window.parseISODateLocal(calendarRefDate);
      if (calendarMode === 'MONTH') {
        ref.setMonth(ref.getMonth() + delta);
      } else if (calendarMode === 'WEEK') {
        ref.setDate(ref.getDate() + (delta * 7));
      }
      calendarRefDate = window.toISODateLocal(ref);
      window.renderCalendarView();
    };

    window.jumpCalendarToday = function() {
      calendarRefDate = window.toISODateLocal(new Date());
      window.renderCalendarView();
    };

    window.getCalendarRangeWindow = function() {
      const ref = window.parseISODateLocal(calendarRefDate);
      if (calendarMode === 'MONTH') {
        const start = new Date(ref.getFullYear(), ref.getMonth(), 1);
        const end = new Date(ref.getFullYear(), ref.getMonth() + 1, 0);
        const monthName = start.toLocaleDateString('pt-BR', { month: 'long', year: 'numeric' });
        return { startISO: window.toISODateLocal(start), endISO: window.toISODateLocal(end), label: monthName };
      }
      if (calendarMode === 'WEEK') {
        const dayOfWeek = ref.getDay();
        const start = new Date(ref);
        start.setDate(ref.getDate() - dayOfWeek);
        const end = new Date(start);
        end.setDate(start.getDate() + 6);
        const label = `Semana: ${window.formatDateBR(window.toISODateLocal(start))} a ${window.formatDateBR(window.toISODateLocal(end))}`;
        return { startISO: window.toISODateLocal(start), endISO: window.toISODateLocal(end), label };
      }
      const sVal = document.getElementById('cal-period-start')?.value || '2026-11-01';
      const eVal = document.getElementById('cal-period-end')?.value || '2026-11-30';
      return {
        startISO: sVal <= eVal ? sVal : eVal,
        endISO: sVal <= eVal ? eVal : sVal,
        label: `${window.formatDateBR(sVal)} a ${window.formatDateBR(eVal)}`
      };
    };

    window.getCalendarScopeLabel = function() {
      const canSeeAllSectors = window.hasPermission('calendario_todos_setores');
      const secScope = canSeeAllSectors ? (document.getElementById('cal-sector-filter')?.value || 'DEFAULT_SECTOR') : 'DEFAULT_SECTOR';
      if (secScope === 'DEFAULT_SECTOR') return `Setor Padrão: ${currentUser.setor}`;
      if (secScope === 'ALL_SECTORS') return 'Todos os Setores da Empresa';
      return `Setor: ${secScope}`;
    };

    window.getCalendarFilteredTrips = function(rangeStartISO, rangeEndISO) {
      const canSeeAllSectors = window.hasPermission('calendario_todos_setores');
      const secScope = canSeeAllSectors ? (document.getElementById('cal-sector-filter')?.value || 'DEFAULT_SECTOR') : 'DEFAULT_SECTOR';
      const statusFilter = document.getElementById('cal-status-filter')?.value || 'ACTIVE';
      const badge = document.getElementById('cal-sector-scope-badge');

      if (badge) {
        badge.textContent = window.getCalendarScopeLabel();
      }

      return trips.filter(t => {
        const ben = users.find(u => u.id === t.beneficiaryId);
        const tripSector = ben?.setor || '';

        if (secScope === 'DEFAULT_SECTOR') {
          if (tripSector !== currentUser.setor) return false;
        } else if (secScope !== 'ALL_SECTORS') {
          if (tripSector !== secScope) return false;
        }

        if (statusFilter === 'ACTIVE') {
          if (t.status === 'CANCELADA' || t.status === 'REJEITADA') return false;
        } else if (statusFilter !== 'ALL') {
          if (t.status !== statusFilter) return false;
        }

        return t.startDate <= rangeEndISO && t.endDate >= rangeStartISO;
      });
    };

    window.getTripCalendarChipStyle = function(status) {
      if (status === 'AUTORIZADA') return 'bg-emerald-50 border-emerald-300 text-emerald-950 hover:bg-emerald-100';
      if (status === 'AGUARDANDO_DIRETORIA') return 'bg-amber-50 border-amber-300 text-amber-950 hover:bg-amber-100';
      if (status === 'RASCUNHO') return 'bg-slate-100 border-slate-300 text-slate-800 hover:bg-slate-200';
      return 'bg-rose-50 border-rose-300 text-rose-900 line-through opacity-80 hover:bg-rose-100';
    };

    window.getTripCalendarDotColor = function(status) {
      if (status === 'AUTORIZADA') return 'bg-emerald-500';
      if (status === 'AGUARDANDO_DIRETORIA') return 'bg-amber-500';
      if (status === 'RASCUNHO') return 'bg-slate-400';
      return 'bg-rose-500';
    };

    window.renderCalendarView = function() {
      const range = window.getCalendarRangeWindow();
      const labelEl = document.getElementById('cal-current-period-label');
      if (labelEl) labelEl.textContent = range.label;

      const visibleTrips = window.getCalendarFilteredTrips(range.startISO, range.endISO);

      const uniquePeople = new Set(visibleTrips.map(t => t.beneficiaryId)).size;
      const uniqueCities = new Set();
      visibleTrips.forEach(t => (t.destinations || []).forEach(d => {
        const m = municipalities.find(x => x.id === d.munId);
        if (m) uniqueCities.add(m.nome);
      }));

      const kpiBox = document.getElementById('calendar-kpis');
      if (kpiBox) {
        kpiBox.innerHTML = `
          <div class="bg-white p-4 rounded-2xl border border-slate-200 flex items-center justify-between">
            <div>
              <span class="text-[11px] font-bold uppercase text-slate-400 block">Viagens Marcadas no Período</span>
              <span class="text-xl font-extrabold text-slate-900 mt-0.5 block">${visibleTrips.length}</span>
            </div>
            <div class="w-10 h-10 rounded-xl bg-brand-soft text-brand flex items-center justify-center">
              <i class="fa-solid fa-calendar-check"></i>
            </div>
          </div>
          <div class="bg-white p-4 rounded-2xl border border-slate-200 flex items-center justify-between">
            <div>
              <span class="text-[11px] font-bold uppercase text-slate-400 block">Colaboradores em Campo</span>
              <span class="text-xl font-extrabold text-emerald-700 mt-0.5 block">${uniquePeople}</span>
            </div>
            <div class="w-10 h-10 rounded-xl bg-emerald-50 text-emerald-700 flex items-center justify-center">
              <i class="fa-solid fa-users"></i>
            </div>
          </div>
          <div class="bg-white p-4 rounded-2xl border border-slate-200 flex items-center justify-between">
            <div>
              <span class="text-[11px] font-bold uppercase text-slate-400 block">Municípios Atendidos</span>
              <span class="text-xl font-extrabold text-amber-700 mt-0.5 block">${uniqueCities.size}</span>
            </div>
            <div class="w-10 h-10 rounded-xl bg-amber-50 text-amber-700 flex items-center justify-center">
              <i class="fa-solid fa-location-dot"></i>
            </div>
          </div>
        `;
      }

      const mainBox = document.getElementById('calendar-main-content');
      if (!mainBox) return;
      const todayISO = window.toISODateLocal(new Date());

      if (calendarMode === 'MONTH') {
        const ref = window.parseISODateLocal(calendarRefDate);
        const year = ref.getFullYear();
        const month = ref.getMonth();
        const firstDayOfMonth = new Date(year, month, 1);
        const startOffset = firstDayOfMonth.getDay();
        const gridStart = new Date(year, month, 1 - startOffset);

        const weekDays = ['Dom', 'Seg', 'Ter', 'Qua', 'Qui', 'Sex', 'Sáb'];
        let cellsHtml = '';

        for (let i = 0; i < 42; i++) {
          const cellDate = new Date(gridStart);
          cellDate.setDate(gridStart.getDate() + i);
          const cellISO = window.toISODateLocal(cellDate);
          const isCurrentMonth = cellDate.getMonth() === month;
          const isToday = cellISO === todayISO;

          const dayTrips = visibleTrips.filter(t => t.startDate <= cellISO && t.endDate >= cellISO);

          cellsHtml += `
            <div class="min-h-[115px] p-2 border-b border-r border-slate-200 flex flex-col gap-1.5 ${
              isCurrentMonth ? 'bg-white' : 'bg-slate-50/70 text-slate-400'
            }">
              <div class="flex items-center justify-between">
                <span class="text-xs font-extrabold ${
                  isToday
                    ? 'w-6 h-6 rounded-full bg-brand text-white flex items-center justify-center'
                    : isCurrentMonth ? 'text-slate-800' : 'text-slate-400'
                }">${cellDate.getDate()}</span>
                ${dayTrips.length > 0 ? `<span class="text-[10px] font-bold text-slate-400">${dayTrips.length}</span>` : ''}
              </div>
              <div class="space-y-1 overflow-y-auto max-h-[82px]">
                ${dayTrips.map(t => {
                  const ben = users.find(u => u.id === t.beneficiaryId);
                  const firstName = (ben?.nome || 'Servidor').split(' ')[0];
                  const dests = (t.destinations || []).map(d => municipalities.find(m => m.id === d.munId)?.nome || '').filter(Boolean).join(', ');
                  return `
                    <button
                      type="button"
                      onclick="window.openTripAuditModal('${t.id}')"
                      title="${t.codigo} • ${ben?.nome || '-'} • ${dests}"
                      class="w-full text-left px-2 py-1 rounded-lg border text-[10px] leading-tight transition truncate flex items-center gap-1 ${window.getTripCalendarChipStyle(t.status)}"
                    >
                      <span class="w-1.5 h-1.5 rounded-full shrink-0 ${window.getTripCalendarDotColor(t.status)}"></span>
                      <span class="font-extrabold truncate">${firstName}</span>
                      <span class="opacity-75 truncate">• ${dests || t.codigo}</span>
                    </button>
                  `;
                }).join('')}
              </div>
            </div>
          `;
        }

        mainBox.innerHTML = `
          <div class="overflow-x-auto">
            <div class="min-w-[780px]">
              <div class="grid grid-cols-7 bg-slate-900 text-white text-[11px] font-extrabold uppercase tracking-wider">
                ${weekDays.map(w => `<div class="p-2.5 text-center border-r border-slate-800 last:border-r-0">${w}</div>`).join('')}
              </div>
              <div class="grid grid-cols-7 border-l border-slate-200">
                ${cellsHtml}
              </div>
            </div>
          </div>
        `;
      } else if (calendarMode === 'WEEK') {
        const start = window.parseISODateLocal(range.startISO);
        const weekDayNames = ['Domingo', 'Segunda', 'Terça', 'Quarta', 'Quinta', 'Sexta', 'Sábado'];
        let colsHtml = '';

        for (let i = 0; i < 7; i++) {
          const d = new Date(start);
          d.setDate(start.getDate() + i);
          const iso = window.toISODateLocal(d);
          const isToday = iso === todayISO;
          const dayTrips = visibleTrips.filter(t => t.startDate <= iso && t.endDate >= iso);

          colsHtml += `
            <div class="min-h-[320px] p-3 border-r border-slate-200 last:border-r-0 flex flex-col gap-2.5 ${isToday ? 'bg-blue-50/30' : 'bg-white'}">
              <div class="pb-2 border-b border-slate-200 flex items-center justify-between">
                <div>
                  <div class="text-[10px] font-extrabold uppercase text-slate-400">${weekDayNames[i]}</div>
                  <div class="text-sm font-extrabold ${isToday ? 'text-brand' : 'text-slate-900'}">${window.formatDateBR(iso)}</div>
                </div>
                <span class="px-2 py-0.5 rounded-full text-[10px] font-extrabold bg-slate-100 text-slate-700">${dayTrips.length}</span>
              </div>
              <div class="space-y-2 flex-1">
                ${dayTrips.map(t => {
                  const ben = users.find(u => u.id === t.beneficiaryId);
                  const dests = (t.destinations || []).map(dx => municipalities.find(m => m.id === dx.munId)?.nome || '').filter(Boolean).join(', ');
                  return `
                    <div
                      onclick="window.openTripAuditModal('${t.id}')"
                      class="cursor-pointer p-2.5 rounded-xl border text-xs space-y-1 transition shadow-2xs ${window.getTripCalendarChipStyle(t.status)}"
                    >
                      <div class="flex items-center justify-between gap-1">
                        <span class="font-mono font-extrabold text-[10px]">${t.codigo}</span>
                        <span class="w-2 h-2 rounded-full ${window.getTripCalendarDotColor(t.status)}"></span>
                      </div>
                      <div class="font-bold leading-snug">${ben?.nome || '-'}</div>
                      <div class="text-[11px] opacity-85 flex items-center gap-1">
                        <i class="fa-solid fa-location-dot text-[10px]"></i>
                        <span class="truncate">${dests}</span>
                      </div>
                      <div class="text-[10px] opacity-75">${window.formatDateBR(t.startDate)} → ${window.formatDateBR(t.endDate)}</div>
                    </div>
                  `;
                }).join('') || `<div class="text-[11px] text-slate-400 italic py-4 text-center">Sem viagens</div>`}
              </div>
            </div>
          `;
        }

        mainBox.innerHTML = `
          <div class="overflow-x-auto">
            <div class="min-w-[920px] grid grid-cols-7">
              ${colsHtml}
            </div>
          </div>
        `;
      } else {
        const sorted = [...visibleTrips].sort((a, b) => a.startDate.localeCompare(b.startDate));
        mainBox.innerHTML = `
          <div class="p-4 bg-slate-50 border-b border-slate-200 flex items-center justify-between text-xs">
            <span class="font-extrabold text-slate-800">Cronograma de Viagens no Período (${range.label})</span>
            <span class="text-slate-500">${sorted.length} registro(s) encontrado(s)</span>
          </div>
          <div class="divide-y divide-slate-100">
            ${sorted.map(t => {
              const ben = users.find(u => u.id === t.beneficiaryId);
              const dests = (t.destinations || []).map(dx => {
                const m = municipalities.find(x => x.id === dx.munId);
                return `${m?.nome || '-'} (${dx.qtdMeia}M / ${dx.qtdPernoite}P)`;
              }).join(' • ');
              const d1 = window.parseISODateLocal(t.startDate);
              const d2 = window.parseISODateLocal(t.endDate);
              const days = Math.round((d2 - d1) / 86400000) + 1;

              return `
                <div class="p-4 hover:bg-slate-50 transition flex flex-wrap items-center justify-between gap-4">
                  <div class="flex items-start gap-3.5 min-w-0 flex-1">
                    <div class="px-3 py-2 rounded-xl border text-center shrink-0 ${window.getTripCalendarChipStyle(t.status)}">
                      <div class="text-[10px] font-extrabold uppercase">${days} dia(s)</div>
                      <div class="text-xs font-extrabold mt-0.5">${window.formatDateBR(t.startDate)}</div>
                      <div class="text-[10px] opacity-80">até ${window.formatDateBR(t.endDate)}</div>
                    </div>
                    <div class="min-w-0 space-y-1">
                      <div class="flex flex-wrap items-center gap-2">
                        <span class="font-mono font-extrabold text-xs text-slate-900">${t.codigo}</span>
                        <span class="px-2 py-0.5 rounded-full text-[10px] font-extrabold uppercase bg-slate-100 text-slate-700">${t.status}</span>
                        <span class="text-[11px] font-semibold text-brand">${ben?.setor || '-'}</span>
                      </div>
                      <div class="text-xs font-bold text-slate-900">${ben?.nome || '-'}</div>
                      <div class="text-xs text-slate-600"><strong>Destinos:</strong> ${dests}</div>
                    </div>
                  </div>
                  <div class="flex items-center gap-2 shrink-0">
                    <button type="button" onclick="window.openTripAuditModal('${t.id}')" class="px-3 py-2 rounded-xl border border-slate-300 hover:bg-white text-xs font-bold text-slate-700">Detalhes</button>
                    <button type="button" onclick="window.openVoucherForTrip('${t.id}')" class="px-3 py-2 rounded-xl bg-brand text-white text-xs font-bold">Espelho</button>
                  </div>
                </div>
              `;
            }).join('') || `<div class="p-8 text-center text-xs text-slate-500">Nenhuma viagem agendada neste intervalo de datas.</div>`}
          </div>
        `;
      }
    };

    // --- ESPELHO OFICIAL DE IMPRESSÃO DO CALENDÁRIO DE VIAGENS ---
    window.applyDynamicPageOrientation = function(orientation) {
      const styleTag = document.getElementById('dynamic-print-orientation');
      if (!styleTag) return;
      if (orientation === 'landscape') {
        styleTag.textContent = '@page { size: A4 landscape; margin: 10mm; }';
      } else {
        styleTag.textContent = '@page { size: A4 portrait; margin: 12mm; }';
      }
    };

    window.setCalendarPrintOrientation = function(orientation) {
      calendarPrintOrientation = orientation === 'landscape' ? 'landscape' : 'portrait';
      window.applyDynamicPageOrientation(calendarPrintOrientation);

      document.querySelectorAll('.cal-orient-btn').forEach(btn => {
        const isActive = btn.getAttribute('data-cal-orient') === calendarPrintOrientation;
        btn.className = `cal-orient-btn px-3 py-1 rounded-lg font-bold transition flex items-center gap-1.5 ${
          isActive
            ? 'bg-amber-400 text-slate-950 shadow-2xs'
            : 'text-slate-300 hover:text-white'
        }`;
      });

      const dialogEl = document.getElementById('calendar-print-dialog');
      if (dialogEl) {
        dialogEl.className = calendarPrintOrientation === 'landscape'
          ? 'max-w-6xl mx-auto bg-white rounded-2xl shadow-2xl overflow-hidden my-4'
          : 'max-w-4xl mx-auto bg-white rounded-2xl shadow-2xl overflow-hidden my-4';
      }

      const hintEl = document.getElementById('cal-print-orientation-hint');
      if (hintEl) {
        const modeText = calendarMode === 'MONTH' ? 'Visão Mensal' : calendarMode === 'WEEK' ? 'Visão Semanal' : 'Visão por Período';
        hintEl.textContent = calendarPrintOrientation === 'landscape'
          ? `${modeText} • Formato Paisagem (A4 Landscape) selecionado para distribuição em 7 colunas`
          : `${modeText} • Formato Retrato (A4 Portrait) selecionado para listagem vertical`;
      }
    };

    window.openCalendarPrintModal = function() {
      // Orientação automática inteligente: Paisagem para Mês/Semana (7 colunas); Retrato para Período (tabela vertical)
      const autoOrientation = (calendarMode === 'MONTH' || calendarMode === 'WEEK') ? 'landscape' : 'portrait';
      window.setCalendarPrintOrientation(autoOrientation);

      const range = window.getCalendarRangeWindow();
      const visibleTrips = window.getCalendarFilteredTrips(range.startISO, range.endISO);
      const brand = systemConfig.brand || {};
      const scopeLabel = window.getCalendarScopeLabel();
      const nowPrintStr = new Date().toLocaleString('pt-BR');
      const printVerificationHash = window.generateHash(`CAL_PRINT|${calendarMode}|${range.startISO}|${range.endISO}|${currentUser.cpf}`);

      const viewModeBadgeMap = {
        MONTH: 'Visão Mensal',
        WEEK: 'Visão Semanal',
        PERIOD: 'Visão por Período'
      };

      const statusLabelMap = {
        AUTORIZADA: 'Autorizada',
        AGUARDANDO_DIRETORIA: 'Aguard. Diretoria',
        RASCUNHO: 'Rascunho',
        CANCELADA: 'Cancelada',
        REJEITADA: 'Rejeitada'
      };

      const statusFilterVal = document.getElementById('cal-status-filter')?.value || 'ACTIVE';
      const statusFilterNames = {
        ACTIVE: 'Ativas (Exceto Canceladas/Rejeitadas)',
        AUTORIZADA: 'Somente Autorizadas',
        AGUARDANDO_DIRETORIA: 'Somente Aguardando Diretoria',
        RASCUNHO: 'Somente Rascunhos',
        ALL: 'Todas (Incluindo Canceladas/Rejeitadas)'
      };

      let bodySectionHtml = '';

      if (calendarMode === 'MONTH') {
        const ref = window.parseISODateLocal(calendarRefDate);
        const year = ref.getFullYear();
        const month = ref.getMonth();
        const firstDayOfMonth = new Date(year, month, 1);
        const startOffset = firstDayOfMonth.getDay();
        const gridStart = new Date(year, month, 1 - startOffset);
        const weekDays = ['Domingo', 'Segunda', 'Terça', 'Quarta', 'Quinta', 'Sexta', 'Sábado'];

        let rowsHtml = '';
        for (let week = 0; week < 6; week++) {
          let tds = '';
          let weekHasCurrentMonthDay = false;
          for (let d = 0; d < 7; d++) {
            const idx = week * 7 + d;
            const cellDate = new Date(gridStart);
            cellDate.setDate(gridStart.getDate() + idx);
            const cellISO = window.toISODateLocal(cellDate);
            const isCurrentMonth = cellDate.getMonth() === month;
            if (isCurrentMonth) weekHasCurrentMonthDay = true;
            const dayTrips = visibleTrips.filter(t => t.startDate <= cellISO && t.endDate >= cellISO);

            tds += `
              <td class="border border-slate-300 align-top p-1.5 w-[14.28%] h-[78px] ${isCurrentMonth ? 'bg-white' : 'bg-slate-100/80 text-slate-400'}">
                <div class="flex items-center justify-between mb-1">
                  <span class="text-[10px] font-extrabold ${isCurrentMonth ? 'text-slate-900' : 'text-slate-400'}">${String(cellDate.getDate()).padStart(2, '0')}</span>
                  ${dayTrips.length > 0 ? `<span class="text-[9px] font-bold text-slate-500">${dayTrips.length}x</span>` : ''}
                </div>
                <div class="space-y-0.5">
                  ${dayTrips.map(t => {
                    const ben = users.find(u => u.id === t.beneficiaryId);
                    const shortName = (ben?.nome || 'Servidor').split(' ').slice(0, 2).join(' ');
                    const dests = (t.destinations || []).map(dx => municipalities.find(m => m.id === dx.munId)?.nome || '').filter(Boolean).join(', ');
                    return `
                      <div class="px-1.5 py-0.5 rounded border text-[9px] leading-tight truncate ${window.getTripCalendarChipStyle(t.status)}">
                        <span class="font-mono font-extrabold">${t.codigo}</span> • <strong>${shortName}</strong> (${dests})
                      </div>
                    `;
                  }).join('')}
                </div>
              </td>
            `;
          }
          if (week < 5 || weekHasCurrentMonthDay) {
            rowsHtml += `<tr>${tds}</tr>`;
          }
        }

        bodySectionHtml = `
          <table class="w-full border-collapse border border-slate-400 table-fixed text-[10px]">
            <thead>
              <tr class="bg-slate-900 text-white uppercase text-[10px] font-extrabold">
                ${weekDays.map(w => `<th class="border border-slate-700 p-2 text-center">${w}</th>`).join('')}
              </tr>
            </thead>
            <tbody>
              ${rowsHtml}
            </tbody>
          </table>
        `;
      } else if (calendarMode === 'WEEK') {
        const start = window.parseISODateLocal(range.startISO);
        const weekDayNames = ['Domingo', 'Segunda-feira', 'Terça-feira', 'Quarta-feira', 'Quinta-feira', 'Sexta-feira', 'Sábado'];
        let headersHtml = '';
        let colsHtml = '';

        for (let i = 0; i < 7; i++) {
          const d = new Date(start);
          d.setDate(start.getDate() + i);
          const iso = window.toISODateLocal(d);
          const dayTrips = visibleTrips.filter(t => t.startDate <= iso && t.endDate >= iso);

          headersHtml += `
            <th class="border border-slate-700 p-2 text-center w-[14.28%]">
              <div class="text-[9px] uppercase text-amber-300">${weekDayNames[i]}</div>
              <div class="text-xs font-extrabold text-white">${window.formatDateBR(iso)}</div>
            </th>
          `;

          colsHtml += `
            <td class="border border-slate-300 align-top p-2 bg-white min-h-[220px]">
              <div class="space-y-1.5">
                ${dayTrips.map(t => {
                  const ben = users.find(u => u.id === t.beneficiaryId);
                  const dests = (t.destinations || []).map(dx => municipalities.find(m => m.id === dx.munId)?.nome || '').filter(Boolean).join(', ');
                  return `
                    <div class="p-2 rounded-lg border text-[10px] space-y-0.5 ${window.getTripCalendarChipStyle(t.status)}">
                      <div class="font-mono font-extrabold text-[9px]">${t.codigo}</div>
                      <div class="font-bold leading-snug">${ben?.nome || '-'}</div>
                      <div class="text-[9px] text-slate-600">${ben?.setor || '-'}</div>
                      <div class="text-[9px] font-semibold">Destino: ${dests}</div>
                      <div class="text-[9px] font-extrabold uppercase pt-0.5">${statusLabelMap[t.status] || t.status}</div>
                    </div>
                  `;
                }).join('') || `<div class="text-[10px] text-slate-400 italic text-center py-6">Sem viagens</div>`}
              </div>
            </td>
          `;
        }

        bodySectionHtml = `
          <table class="w-full border-collapse border border-slate-400 table-fixed text-xs">
            <thead>
              <tr class="bg-slate-900 text-white">${headersHtml}</tr>
            </thead>
            <tbody>
              <tr>${colsHtml}</tr>
            </tbody>
          </table>
        `;
      } else {
        const sorted = [...visibleTrips].sort((a, b) => a.startDate.localeCompare(b.startDate));
        let validCount = 0;
        let validLiquidSum = 0;

        const rowsHtml = sorted.map((t, index) => {
          const ben = users.find(u => u.id === t.beneficiaryId);
          const fin = window.computeTripFinancials(t);
          const dests = (t.destinations || []).map(dx => {
            const m = municipalities.find(x => x.id === dx.munId);
            return `${m?.nome || '-'} (${dx.qtdMeia}M / ${dx.qtdPernoite}P)`;
          }).join(' • ');
          const included = window.isTripIncludedInCostSummary(t);
          if (included) {
            validCount++;
            validLiquidSum += fin.grandTotal;
          }

          return `
            <tr class="${included ? '' : 'bg-rose-50/50 text-slate-400 line-through'}">
              <td class="border border-slate-300 p-2 text-center font-mono">${index + 1}</td>
              <td class="border border-slate-300 p-2 font-mono font-bold text-slate-900">${t.codigo}</td>
              <td class="border border-slate-300 p-2 font-semibold">${ben?.nome || '-'}</td>
              <td class="border border-slate-300 p-2">${ben?.setor || '-'}</td>
              <td class="border border-slate-300 p-2 whitespace-nowrap">${window.formatDateBR(t.startDate)} a ${window.formatDateBR(t.endDate)}</td>
              <td class="border border-slate-300 p-2">${dests}</td>
              <td class="border border-slate-300 p-2 text-center font-bold uppercase text-[10px]">${statusLabelMap[t.status] || t.status}</td>
              <td class="border border-slate-300 p-2 text-right font-bold">${window.formatBRL(fin.grandTotal)}</td>
            </tr>
          `;
        }).join('') || `<tr><td colspan="8" class="border border-slate-300 p-5 text-center text-slate-500">Nenhuma viagem agendada para o período e filtros selecionados.</td></tr>`;

        bodySectionHtml = `
          <table class="w-full border-collapse border border-slate-300 text-[11px]">
            <thead class="bg-slate-900 text-white uppercase text-[10px] font-extrabold">
              <tr>
                <th class="border border-slate-700 p-2 text-center w-8">#</th>
                <th class="border border-slate-700 p-2 text-left">Protocolo</th>
                <th class="border border-slate-700 p-2 text-left">Colaborador Beneficiário</th>
                <th class="border border-slate-700 p-2 text-left">Setor</th>
                <th class="border border-slate-700 p-2 text-left">Período</th>
                <th class="border border-slate-700 p-2 text-left">Municípios Destino</th>
                <th class="border border-slate-700 p-2 text-center">Status</th>
                <th class="border border-slate-700 p-2 text-right">Valor Líquido</th>
              </tr>
            </thead>
            <tbody>
              ${rowsHtml}
            </tbody>
            <tfoot>
              <tr class="bg-slate-100 font-extrabold text-slate-900">
                <td colspan="6" class="border border-slate-300 p-2 text-right uppercase text-[10px]">Total Consolidado no Período (${validCount} viagem(ns) válida(s)):</td>
                <td class="border border-slate-300 p-2 text-center text-[10px]">Exclui Cancel./Rejeit.</td>
                <td class="border border-slate-300 p-2 text-right text-brand">${window.formatBRL(validLiquidSum)}</td>
              </tr>
            </tfoot>
          </table>
        `;
      }

      const area = document.getElementById('calendar-print-area');
      if (area) {
        area.innerHTML = `
          <!-- Cabeçalho Institucional White-Label -->
          <div class="flex items-start justify-between border-b-2 border-slate-900 pb-4 gap-4">
            <div class="flex items-center gap-3.5">
              ${brand.logoDataUrl
                ? `<img src="${brand.logoDataUrl}" class="w-14 h-14 object-contain border border-slate-200 rounded-xl p-1 bg-white" alt="Logomarca" />`
                : `<div class="w-12 h-12 rounded-xl bg-brand text-white flex items-center justify-center shrink-0"><i class="fa-solid fa-route text-xl text-amber-300"></i></div>`
              }
              <div>
                <div class="text-base font-extrabold uppercase text-slate-900">${brand.companyName || 'Empresa Corporativa'}</div>
                <div class="text-[11px] text-slate-600">CNPJ: ${brand.cnpj || '-'} • ${brand.address || '-'}</div>
                <div class="text-[11px] text-slate-600">${brand.contact || '-'}</div>
              </div>
            </div>
            <div class="text-right shrink-0">
              <span class="inline-block px-2.5 py-0.5 rounded-full bg-brand-soft text-brand text-[10px] font-extrabold uppercase tracking-wider mb-1">
                ${viewModeBadgeMap[calendarMode] || 'Calendário'}
              </span>
              <div class="text-sm font-extrabold uppercase text-slate-900">Cronograma Oficial de Viagens</div>
              <div class="text-xs font-bold text-slate-700 capitalize mt-0.5">${range.label}</div>
            </div>
          </div>

          <!-- Faixa de Metadados do Filtro -->
          <div class="grid grid-cols-1 sm:grid-cols-3 gap-3 p-3 rounded-xl bg-slate-50 border border-slate-200 text-[11px]">
            <div>
              <span class="text-[10px] font-extrabold uppercase text-slate-400 block">Escopo / Setor Filtrado</span>
              <strong class="text-slate-900">${scopeLabel}</strong>
            </div>
            <div>
              <span class="text-[10px] font-extrabold uppercase text-slate-400 block">Filtro de Status & Total</span>
              <strong class="text-slate-900">${statusFilterNames[statusFilterVal] || statusFilterVal} (${visibleTrips.length} viagem(ns))</strong>
            </div>
            <div>
              <span class="text-[10px] font-extrabold uppercase text-slate-400 block">Emissão do Relatório</span>
              <strong class="text-slate-900">${nowPrintStr}</strong>
            </div>
          </div>

          <!-- Corpo do Calendário -->
          <div>
            ${bodySectionHtml}
          </div>

          <!-- Legenda & Rodapé Oficial de Conferência -->
          <div class="pt-3 border-t border-slate-300 flex flex-wrap items-center justify-between gap-4 text-[10px]">
            <div class="flex flex-wrap items-center gap-3">
              <span class="font-extrabold uppercase text-slate-500">Legenda:</span>
              <span class="inline-flex items-center gap-1 font-semibold"><span class="w-2.5 h-2.5 rounded-full bg-emerald-500 inline-block"></span> Autorizada</span>
              <span class="inline-flex items-center gap-1 font-semibold"><span class="w-2.5 h-2.5 rounded-full bg-amber-500 inline-block"></span> Aguardando Diretoria</span>
              <span class="inline-flex items-center gap-1 font-semibold"><span class="w-2.5 h-2.5 rounded-full bg-slate-400 inline-block"></span> Rascunho</span>
              <span class="inline-flex items-center gap-1 font-semibold"><span class="w-2.5 h-2.5 rounded-full bg-rose-500 inline-block"></span> Cancelada / Rejeitada</span>
            </div>

            <div class="text-right text-slate-600">
              <div>Emitido por: <strong>${currentUser.nome}</strong> (${window.getRoleLabel(currentUser.nivelAcesso)})</div>
              <div class="font-mono text-[9px] text-slate-500">Verificador: ${printVerificationHash}</div>
            </div>
          </div>
        `;
      }

      document.getElementById('voucher-print-area')?.classList.remove('active-print-surface');
      document.getElementById('calendar-print-area')?.classList.add('active-print-surface');
      document.getElementById('calendar-print-modal')?.classList.remove('hidden');
    };

    window.triggerCalendarPrint = function() {
      window.applyDynamicPageOrientation(calendarPrintOrientation);
      document.getElementById('voucher-print-area')?.classList.remove('active-print-surface');
      document.getElementById('calendar-print-area')?.classList.add('active-print-surface');
      window.print();
    };

    window.closeCalendarPrintModal = function() {
      document.getElementById('calendar-print-area')?.classList.remove('active-print-surface');
      document.getElementById('calendar-print-modal')?.classList.add('hidden');
    };

    // =========================================================================
    // 12. HISTÓRICO DE SOLICITAÇÕES (COM ESCOPO RBAC POR PERFIL)
    // =========================================================================
    window.initHistoryView = function() {
      const canSeeAllHistory = window.hasPermission('historico_todos');
      const scopeWrap = document.getElementById('hist-user-scope-wrapper');
      const scopeSelect = document.getElementById('hist-user-scope');
      const searchCol = document.getElementById('hist-search-col');
      const badge = document.getElementById('hist-scope-badge');

      if (canSeeAllHistory && scopeWrap && scopeSelect) {
        scopeWrap.classList.remove('hidden');
        if (searchCol) searchCol.className = 'lg:col-span-3';
        const prev = scopeSelect.value || 'ALL_USERS';
        scopeSelect.innerHTML = `
          <option value="ALL_USERS">Todos os Colaboradores (Geral)</option>
          <option value="${currentUser.id}">Apenas Minhas Solicitações (${currentUser.nome})</option>
          ${users
            .filter(u => u.id !== currentUser.id)
            .map(u => `<option value="${u.id}">${u.nome} (${u.setor})</option>`)
            .join('')}
        `;
        scopeSelect.value = prev;
        if (badge) badge.textContent = 'Visão Completa Liberada (RBAC)';
      } else {
        if (scopeWrap) scopeWrap.classList.add('hidden');
        if (searchCol) searchCol.className = 'lg:col-span-6';
        if (badge) badge.textContent = `Exibindo apenas solicitações de: ${currentUser.nome}`;
      }

      window.updateHistoryPresetButtonsUI();
      window.renderHistoryView();
    };

    window.updateHistoryPresetButtonsUI = function() {
      document.querySelectorAll('.hist-preset-btn').forEach(btn => {
        const active = btn.getAttribute('data-hist-preset') === currentHistoryPreset;
        btn.className = `hist-preset-btn px-3 py-1.5 rounded-lg text-xs font-bold transition ${
          active ? 'bg-brand text-white shadow-2xs' : 'bg-slate-100 text-slate-700 hover:bg-slate-200'
        }`;
      });
    };

    window.applyHistoryPeriodPreset = function(preset) {
      currentHistoryPreset = preset;
      window.updateHistoryPresetButtonsUI();

      const startEl = document.getElementById('hist-date-start');
      const endEl = document.getElementById('hist-date-end');
      const today = new Date();
      const todayISO = window.toISODateLocal(today);

      if (startEl && endEl) {
        if (preset === 'ALL') {
          startEl.value = '';
          endEl.value = '';
        } else if (preset === 'TODAY') {
          startEl.value = todayISO;
          endEl.value = todayISO;
        } else if (preset === 'LAST_7') {
          const d = new Date(today);
          d.setDate(today.getDate() - 6);
          startEl.value = window.toISODateLocal(d);
          endEl.value = todayISO;
        } else if (preset === 'THIS_MONTH') {
          startEl.value = window.toISODateLocal(new Date(today.getFullYear(), today.getMonth(), 1));
          endEl.value = window.toISODateLocal(new Date(today.getFullYear(), today.getMonth() + 1, 0));
        } else if (preset === 'LAST_MONTH') {
          startEl.value = window.toISODateLocal(new Date(today.getFullYear(), today.getMonth() - 1, 1));
          endEl.value = window.toISODateLocal(new Date(today.getFullYear(), today.getMonth(), 0));
        } else if (preset === 'THIS_YEAR') {
          startEl.value = `${today.getFullYear()}-01-01`;
          endEl.value = `${today.getFullYear()}-12-31`;
        }
      }

      window.renderHistoryView();
    };

    window.onHistoryCustomDateChange = function() {
      currentHistoryPreset = 'CUSTOM';
      window.updateHistoryPresetButtonsUI();
      window.renderHistoryView();
    };

    window.resetHistoryFilters = function() {
      currentHistoryPreset = 'ALL';
      window.updateHistoryPresetButtonsUI();
      const startEl = document.getElementById('hist-date-start');
      const endEl = document.getElementById('hist-date-end');
      const stEl = document.getElementById('hist-status');
      const qEl = document.getElementById('hist-search');
      if (startEl) startEl.value = '';
      if (endEl) endEl.value = '';
      if (stEl) stEl.value = 'ALL';
      if (qEl) qEl.value = '';
      if (window.hasPermission('historico_todos')) {
        const scEl = document.getElementById('hist-user-scope');
        if (scEl) scEl.value = 'ALL_USERS';
      }
      window.renderHistoryView();
    };

    window.getHistoryFilteredTrips = function() {
      const canSeeAllHistory = window.hasPermission('historico_todos');
      const selectedUserScope = canSeeAllHistory ? (document.getElementById('hist-user-scope')?.value || 'ALL_USERS') : currentUser.id;
      const dateStart = document.getElementById('hist-date-start')?.value || '';
      const dateEnd = document.getElementById('hist-date-end')?.value || '';
      const status = document.getElementById('hist-status')?.value || 'ALL';
      const query = String(document.getElementById('hist-search')?.value || '').trim().toLowerCase();

      return trips.filter(t => {
        if (!canSeeAllHistory) {
          if (t.beneficiaryId !== currentUser.id && t.creatorId !== currentUser.id) return false;
        } else if (selectedUserScope !== 'ALL_USERS') {
          if (t.beneficiaryId !== selectedUserScope && t.creatorId !== selectedUserScope) return false;
        }

        if (dateStart && t.startDate < dateStart) return false;
        if (dateEnd && t.startDate > dateEnd) return false;
        if (status !== 'ALL' && t.status !== status) return false;

        if (query) {
          const ben = users.find(u => u.id === t.beneficiaryId);
          const dests = (t.destinations || []).map(d => municipalities.find(m => m.id === d.munId)?.nome || '').join(' ');
          const hay = `${t.codigo} ${ben?.nome || ''} ${ben?.setor || ''} ${dests} ${t.justification || ''}`.toLowerCase();
          if (!hay.includes(query)) return false;
        }
        return true;
      });
    };

    window.renderHistoryView = function() {
      const list = window.getHistoryFilteredTrips();
      let approvedCount = 0;
      let pendingCount = 0;
      let cancelledOrRejectedCount = 0;
      let totalValidValue = 0;

      list.forEach(t => {
        const fin = window.computeTripFinancials(t);
        if (t.status === 'AUTORIZADA') approvedCount++;
        if (t.status === 'AGUARDANDO_DIRETORIA' || t.status === 'RASCUNHO') pendingCount++;
        if (t.status === 'CANCELADA' || t.status === 'REJEITADA') cancelledOrRejectedCount++;
        if (window.isTripIncludedInCostSummary(t)) totalValidValue += fin.grandTotal;
      });

      const kpiBox = document.getElementById('history-kpi-cards');
      if (kpiBox) {
        kpiBox.innerHTML = `
          <div class="bg-white p-3.5 rounded-2xl border border-slate-200">
            <span class="text-[10px] font-bold uppercase text-slate-400 block">Registros Filtrados</span>
            <strong class="text-lg font-extrabold text-slate-900 mt-0.5 block">${list.length}</strong>
          </div>
          <div class="bg-white p-3.5 rounded-2xl border border-emerald-200 bg-emerald-50/40">
            <span class="text-[10px] font-bold uppercase text-emerald-700 block">Aprovadas</span>
            <strong class="text-lg font-extrabold text-emerald-800 mt-0.5 block">${approvedCount}</strong>
          </div>
          <div class="bg-white p-3.5 rounded-2xl border border-amber-200 bg-amber-50/40">
            <span class="text-[10px] font-bold uppercase text-amber-700 block">Em Andamento / Pendentes</span>
            <strong class="text-lg font-extrabold text-amber-800 mt-0.5 block">${pendingCount}</strong>
          </div>
          <div class="bg-white p-3.5 rounded-2xl border border-rose-200 bg-rose-50/40">
            <span class="text-[10px] font-bold uppercase text-rose-700 block">Canceladas / Rejeitadas</span>
            <strong class="text-lg font-extrabold text-rose-800 mt-0.5 block">${cancelledOrRejectedCount}</strong>
          </div>
          <div class="bg-white p-3.5 rounded-2xl border border-brand-soft bg-brand-soft/40">
            <span class="text-[10px] font-bold uppercase text-brand block">Total Válido Líquido</span>
            <strong class="text-lg font-extrabold text-brand mt-0.5 block">${window.formatBRL(totalValidValue)}</strong>
          </div>
        `;
      }

      const statusMap = {
        RASCUNHO: ['Rascunho', 'bg-slate-100 text-slate-700'],
        AGUARDANDO_DIRETORIA: ['Aguard. Diretoria', 'bg-amber-100 text-amber-900'],
        AUTORIZADA: ['Autorizada', 'bg-emerald-100 text-emerald-900'],
        REJEITADA: ['Rejeitada', 'bg-rose-100 text-rose-900'],
        CANCELADA: ['Cancelada', 'bg-rose-50 text-rose-700 border border-rose-200']
      };

      const tbody = document.getElementById('history-table-body');
      if (tbody) {
        tbody.innerHTML = list.map(t => {
          const ben = users.find(u => u.id === t.beneficiaryId);
          const fin = window.computeTripFinancials(t);
          const dests = (t.destinations || []).map(d => municipalities.find(m => m.id === d.munId)?.nome || '-').join(', ');
          const [stLabel, stCls] = statusMap[t.status] || [t.status, 'bg-slate-100 text-slate-700'];

          return `
            <tr class="hover:bg-slate-50">
              <td class="p-3.5 font-mono font-bold text-slate-900">${t.codigo}</td>
              <td class="p-3.5 text-slate-500">${t.createdAt || window.formatDateBR(t.startDate)}</td>
              <td class="p-3.5">
                <div class="font-bold text-slate-900">${ben?.nome || '-'}</div>
                <div class="text-[11px] text-slate-500">${ben?.setor || '-'}</div>
              </td>
              <td class="p-3.5 font-semibold text-slate-700">${dests}</td>
              <td class="p-3.5 text-slate-600">${window.formatDateBR(t.startDate)} a ${window.formatDateBR(t.endDate)}</td>
              <td class="p-3.5 text-right text-amber-800 font-semibold">${window.formatBRL(fin.fuelTotal)}</td>
              <td class="p-3.5 text-right font-extrabold text-slate-900">${window.formatBRL(fin.grandTotal)}</td>
              <td class="p-3.5 text-center"><span class="px-2.5 py-0.5 rounded-full text-[10px] font-extrabold uppercase ${stCls}">${stLabel}</span></td>
              <td class="p-3.5 text-right space-x-1 whitespace-nowrap">
                <button type="button" onclick="window.openTripAuditModal('${t.id}')" class="px-2.5 py-1 rounded-lg border border-slate-300 hover:bg-white font-bold text-slate-700">Auditoria</button>
                <button type="button" onclick="window.openVoucherForTrip('${t.id}')" class="px-2.5 py-1 rounded-lg bg-brand text-white font-bold">Espelho</button>
              </td>
            </tr>
          `;
        }).join('') || `<tr><td colspan="9" class="p-6 text-center text-slate-400">Nenhuma solicitação encontrada no histórico.</td></tr>`;
      }
    };

    window.exportHistoryFilteredCSV = function() {
      const list = window.getHistoryFilteredTrips();
      const lines = ['Codigo;Emissao;Beneficiario;Setor;Destinos;Inicio;Fim;Diarias;Combustivel;Ressarcimento;Devolucao;Total Liquido;Status'];
      list.forEach(t => {
        const ben = users.find(u => u.id === t.beneficiaryId);
        const fin = window.computeTripFinancials(t);
        const dests = (t.destinations || []).map(d => municipalities.find(m => m.id === d.munId)?.nome || '').join(' / ');
        lines.push(`${t.codigo};${t.createdAt};${ben?.nome || ''};${ben?.setor || ''};${dests};${t.startDate};${t.endDate};${fin.diariasTotal.toFixed(2)};${fin.fuelTotal.toFixed(2)};${fin.ressarcimentoTotal.toFixed(2)};${fin.devolucaoTotal.toFixed(2)};${fin.grandTotal.toFixed(2)};${t.status}`);
      });
      const blob = new Blob(['\uFEFF' + lines.join('\n')], { type: 'text/csv;charset=utf-8;' });
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = `SisDiarias_Historico_${new Date().toISOString().slice(0, 10)}.csv`;
      a.click();
      window.showToast('Histórico exportado em CSV!', 'success');
    };

    window.openTripAuditModal = function(tripId) {
      const t = trips.find(x => x.id === tripId);
      if (!t) return;
      const ben = users.find(u => u.id === t.beneficiaryId);
      const creator = users.find(u => u.id === t.creatorId);
      const veh = vehicles.find(v => v.id === t.vehicleId);
      const fin = window.computeTripFinancials(t);
      const allTripAdjustments = adjustments.filter(a => a.tripId === t.id);

      const titleEl = document.getElementById('tam-header-title');
      if (titleEl) titleEl.textContent = `Auditoria & Detalhes • ${t.codigo}`;

      const bodyEl = document.getElementById('trip-audit-modal-body');
      if (bodyEl) {
        bodyEl.innerHTML = `
          <div class="grid grid-cols-1 sm:grid-cols-2 gap-3 p-4 rounded-2xl bg-slate-50 border border-slate-200">
            <div><span class="text-slate-400 block uppercase font-bold text-[10px]">Beneficiário</span><strong class="text-slate-900">${ben?.nome || '-'}</strong></div>
            <div><span class="text-slate-400 block uppercase font-bold text-[10px]">Emitido Por</span><strong class="text-slate-900">${creator?.nome || '-'}</strong></div>
            <div><span class="text-slate-400 block uppercase font-bold text-[10px]">Período da Viagem</span><strong>${window.formatDateBR(t.startDate)} a ${window.formatDateBR(t.endDate)}</strong></div>
            <div><span class="text-slate-400 block uppercase font-bold text-[10px]">Deslocamento</span><strong>${t.transportMode}${veh ? ` (${veh.placa})` : ''}</strong></div>
            <div><span class="text-slate-400 block uppercase font-bold text-[10px]">Financeiro Líquido</span><strong class="text-brand">${window.formatBRL(fin.grandTotal)} (Base ${window.formatBRL(fin.baseTripTotal)})</strong></div>
            <div><span class="text-slate-400 block uppercase font-bold text-[10px]">Status Atual</span><strong>${t.status}</strong></div>
          </div>

          ${allTripAdjustments.length > 0 ? `
            <div class="space-y-2">
              <h4 class="font-extrabold uppercase text-slate-600 text-[11px]">Devoluções e Ressarcimentos Vinculados (${allTripAdjustments.length})</h4>
              ${allTripAdjustments.map(a => {
                const isRessarc = a.tipo === 'RESSARCIMENTO';
                const isAtivo = a.status === 'ATIVO';
                return `
                  <div class="p-3.5 rounded-xl border ${isAtivo ? (isRessarc ? 'bg-emerald-50 border-emerald-200 text-emerald-950' : 'bg-rose-50 border-rose-200 text-rose-950') : 'bg-slate-100 border-slate-300 text-slate-500'} space-y-1">
                    <div class="flex items-center justify-between font-extrabold uppercase text-[11px]">
                      <span>${a.codigoAjuste} • ${isRessarc ? `Ressarcimento (+ ${window.formatBRL(a.valor)})` : `Devolução (- ${window.formatBRL(a.valor)})`}</span>
                      <span>${a.status}</span>
                    </div>
                    <div><strong>Especificação:</strong> ${a.justificativa}</div>
                    ${a.assinatura ? `<div class="font-mono text-[10px] opacity-80">Assinado por ${a.assinatura.signerName} em ${a.assinatura.timestamp} • ${a.assinatura.hash}</div>` : ''}
                  </div>
                `;
              }).join('')}
            </div>
          ` : ''}

          <div class="space-y-2">
            <h4 class="font-extrabold uppercase text-slate-600 text-[11px]">Documentos / Arquivos Anexos (${(t.attachments || []).length})</h4>
            ${(t.attachments && t.attachments.length > 0) ? `
              <div class="grid grid-cols-1 sm:grid-cols-2 gap-2">
                ${t.attachments.map((att, idx) => {
                  const isPdf = String(att.type || '').includes('pdf') || String(att.name || '').toLowerCase().endsWith('.pdf');
                  const badgeLabel = isPdf ? 'PDF' : 'IMAGEM';
                  const badgeCls = isPdf ? 'bg-rose-100 text-rose-800 border-rose-200' : 'bg-blue-100 text-blue-800 border-blue-200';
                  return `
                    <div class="p-2.5 rounded-xl border border-slate-200 bg-slate-50 flex items-center justify-between gap-2">
                      <div class="min-w-0 flex items-center gap-2">
                        <span class="px-1.5 py-0.5 rounded border text-[9px] font-extrabold shrink-0 ${badgeCls}">${badgeLabel}</span>
                        <span class="font-bold text-slate-800 truncate" title="${att.name}">${idx + 1}. ${att.name}</span>
                      </div>
                      <span class="text-[10px] font-mono text-slate-500 shrink-0">${att.size || '-'}</span>
                    </div>
                  `;
                }).join('')}
              </div>
            ` : `
              <div class="p-3 rounded-xl border border-dashed border-slate-300 bg-slate-50 text-slate-500 italic">
                Nenhum documento anexo vinculado a esta solicitação.
              </div>
            `}
          </div>

          <div class="space-y-2">
            <h4 class="font-extrabold uppercase text-slate-600 text-[11px]">Trilha de Assinaturas e Eventos</h4>
            <div class="p-3 rounded-xl border border-slate-200 bg-white space-y-1">
              <div class="font-bold text-slate-800">1. Criação do Registro</div>
              <div class="text-slate-500">Data/Hora: ${t.createdAt} • Por: ${creator?.nome || '-'}</div>
            </div>
            ${t.requesterSignature ? `
              <div class="p-3 rounded-xl border border-blue-200 bg-blue-50/40 space-y-1">
                <div class="font-bold text-blue-950">2. Assinatura Eletrônica do Solicitante</div>
                <div class="text-slate-700">${t.requesterSignature.signerName} (CPF ${t.requesterSignature.signerCpf}) em ${t.requesterSignature.timestamp}</div>
                <div class="font-mono text-[10px] text-blue-800 break-all">Hash: ${t.requesterSignature.hash}</div>
              </div>
            ` : ''}
            ${t.directorApproval ? `
              <div class="p-3 rounded-xl border ${t.status === 'AUTORIZADA' ? 'border-emerald-200 bg-emerald-50/40' : 'border-rose-200 bg-rose-50/40'} space-y-1">
                <div class="font-bold">${t.status === 'AUTORIZADA' ? '3. Autorização da Diretoria' : '3. Rejeição pela Diretoria'}</div>
                <div class="text-slate-700">${t.directorApproval.approverName} (CPF ${t.directorApproval.approverCpf}) em ${t.directorApproval.timestamp}</div>
                ${t.directorApproval.reason ? `<div class="text-rose-800 font-semibold">Motivo: ${t.directorApproval.reason}</div>` : ''}
                <div class="font-mono text-[10px] break-all">Hash: ${t.directorApproval.hash}</div>
              </div>
            ` : ''}
            ${t.cancellation ? `
              <div class="p-3 rounded-xl border border-rose-300 bg-rose-50 space-y-1">
                <div class="font-bold text-rose-900">Registro de Cancelamento</div>
                <div class="text-rose-800">Por ${t.cancellation.byName} (CPF ${t.cancellation.byCpf}) em ${t.cancellation.timestamp}</div>
                <div class="text-rose-900 font-semibold">Motivo: ${t.cancellation.reason}</div>
                <div class="font-mono text-[10px] text-rose-800 break-all">Hash: ${t.cancellation.hash}</div>
              </div>
            ` : ''}
          </div>

          <div class="flex justify-end gap-2 pt-2">
            <button type="button" onclick="window.closeTripAuditModal()" class="px-4 py-2 rounded-xl border border-slate-300 font-bold text-slate-700">Fechar</button>
            <button type="button" onclick="window.closeTripAuditModal(); window.openVoucherForTrip('${t.id}');" class="px-4 py-2 rounded-xl bg-brand text-white font-bold">Abrir Espelho Oficial</button>
          </div>
        `;
      }

      document.getElementById('trip-audit-modal')?.classList.remove('hidden');
    };

    window.closeTripAuditModal = function() {
      document.getElementById('trip-audit-modal')?.classList.add('hidden');
    };

    // =========================================================================
    // 13. RELATÓRIOS POR PERÍODO (CANCELADAS E REJEITADAS FORA DOS CUSTOS)
    // =========================================================================
    window.getFilteredReportTrips = function() {
      const s = document.getElementById('rep-start')?.value || '2026-01-01';
      const e = document.getElementById('rep-end')?.value || '2026-12-31';
      const st = document.getElementById('rep-status')?.value || 'ALL';
      return trips.filter(t => {
        if (t.startDate < s || t.startDate > e) return false;
        if (st !== 'ALL' && t.status !== st) return false;
        return true;
      });
    };

    window.renderReports = function() {
      const list = window.getFilteredReportTrips();
      let validTripsCount = 0;
      let excludedTripsCount = 0;
      let sumDiarias = 0;
      let sumFuel = 0;
      let sumRessarc = 0;
      let sumDevol = 0;
      let sumGrand = 0;
      const sectorTotals = {};

      list.forEach(t => {
        const fin = window.computeTripFinancials(t);
        const included = window.isTripIncludedInCostSummary(t);

        if (included) {
          validTripsCount++;
          sumDiarias += fin.diariasTotal;
          sumFuel += fin.fuelTotal;
          sumRessarc += fin.ressarcimentoTotal;
          sumDevol += fin.devolucaoTotal;
          sumGrand += fin.grandTotal;

          const ben = users.find(u => u.id === t.beneficiaryId);
          const sec = ben?.setor || 'SETOR NÃO INFORMADO';
          if (!sectorTotals[sec]) {
            sectorTotals[sec] = { count: 0, diarias: 0, fuel: 0, ressarc: 0, devol: 0, total: 0 };
          }
          sectorTotals[sec].count += 1;
          sectorTotals[sec].diarias += fin.diariasTotal;
          sectorTotals[sec].fuel += fin.fuelTotal;
          sectorTotals[sec].ressarc += fin.ressarcimentoTotal;
          sectorTotals[sec].devol += fin.devolucaoTotal;
          sectorTotals[sec].total += fin.grandTotal;
        } else {
          excludedTripsCount++;
        }
      });

      const cardsEl = document.getElementById('reports-summary-cards');
      if (cardsEl) {
        cardsEl.innerHTML = `
          <div class="bg-white p-4 rounded-2xl border border-slate-200">
            <span class="text-[10px] font-bold uppercase text-slate-400 block">Viagens Válidas</span>
            <strong class="text-xl font-extrabold text-slate-900 mt-1 block">${validTripsCount}</strong>
            <span class="text-[11px] text-slate-500 mt-0.5 block">${excludedTripsCount} desconsiderada(s)</span>
          </div>
          <div class="bg-white p-4 rounded-2xl border border-slate-200">
            <span class="text-[10px] font-bold uppercase text-slate-400 block">Total Diárias</span>
            <strong class="text-xl font-extrabold text-slate-900 mt-1 block">${window.formatBRL(sumDiarias)}</strong>
            <span class="text-[11px] text-slate-500 mt-0.5 block">Meias e pernoites</span>
          </div>
          <div class="bg-white p-4 rounded-2xl border border-amber-200 bg-amber-50/40">
            <span class="text-[10px] font-bold uppercase text-amber-800 block">Total Combustível</span>
            <strong class="text-xl font-extrabold text-amber-900 mt-1 block">${window.formatBRL(sumFuel)}</strong>
            <span class="text-[11px] text-amber-800/80 mt-0.5 block">Abastecimento extra</span>
          </div>
          <div class="bg-white p-4 rounded-2xl border border-emerald-200 bg-emerald-50/40">
            <span class="text-[10px] font-bold uppercase text-emerald-700 block">Ressarcimentos (+)</span>
            <strong class="text-xl font-extrabold text-emerald-800 mt-1 block">+ ${window.formatBRL(sumRessarc)}</strong>
            <span class="text-[11px] text-emerald-700/80 mt-0.5 block">Reembolsos válidos</span>
          </div>
          <div class="bg-white p-4 rounded-2xl border border-rose-200 bg-rose-50/40">
            <span class="text-[10px] font-bold uppercase text-rose-700 block">Devoluções (-)</span>
            <strong class="text-xl font-extrabold text-rose-800 mt-1 block">- ${window.formatBRL(sumDevol)}</strong>
            <span class="text-[11px] text-rose-700/80 mt-0.5 block">Restituições válidas</span>
          </div>
          <div class="bg-white p-4 rounded-2xl border border-brand-soft bg-brand-soft/40">
            <span class="text-[10px] font-bold uppercase text-brand block">Total Geral Líquido</span>
            <strong class="text-xl font-extrabold text-brand mt-1 block">${window.formatBRL(sumGrand)}</strong>
            <span class="text-[11px] text-slate-600 mt-0.5 block">Custo líquido efetivo</span>
          </div>
        `;
      }

      const noteBox = document.getElementById('reports-financial-note');
      if (noteBox) {
        if (excludedTripsCount > 0) {
          noteBox.innerHTML = `
            <div class="p-3.5 rounded-2xl bg-amber-50 border border-amber-200 text-xs text-amber-950 flex items-center gap-2">
              <i class="fa-solid fa-circle-info text-amber-600"></i>
              <span><strong>Regra de Integridade Financeira:</strong> ${excludedTripsCount} solicitação(ões) com status <strong>CANCELADA</strong> ou <strong>REJEITADA</strong> neste período permanecem listadas para rastreabilidade, mas foram automaticamente <strong>desconsideradas dos somatórios de custos (diárias, combustível, ressarcimentos, devoluções e total líquido)</strong>.</span>
            </div>
          `;
        } else {
          noteBox.innerHTML = '';
        }
      }

      const sectorKeys = Object.keys(sectorTotals).sort((a, b) => sectorTotals[b].total - sectorTotals[a].total);
      const secTbody = document.getElementById('reports-sector-summary');
      if (secTbody) {
        secTbody.innerHTML = sectorKeys.map(sec => {
          const sObj = sectorTotals[sec];
          return `
            <tr class="hover:bg-slate-50">
              <td class="p-3 font-bold text-slate-900">${sec}</td>
              <td class="p-3 text-center font-semibold text-slate-700">${sObj.count}</td>
              <td class="p-3 text-right text-slate-800">${window.formatBRL(sObj.diarias)}</td>
              <td class="p-3 text-right text-amber-800 font-semibold">${window.formatBRL(sObj.fuel)}</td>
              <td class="p-3 text-right text-emerald-700 font-bold">${sObj.ressarc > 0 ? `+ ${window.formatBRL(sObj.ressarc)}` : 'R$ 0,00'}</td>
              <td class="p-3 text-right text-rose-700 font-bold">${sObj.devol > 0 ? `- ${window.formatBRL(sObj.devol)}` : 'R$ 0,00'}</td>
              <td class="p-3 text-right font-extrabold text-brand">${window.formatBRL(sObj.total)}</td>
            </tr>
          `;
        }).join('') || `<tr><td colspan="7" class="p-4 text-center text-xs text-slate-400">Nenhum custo válido apurado por setor no período selecionado.</td></tr>`;
      }

      const repTbody = document.getElementById('reports-table-body');
      if (repTbody) {
        repTbody.innerHTML = list.map(t => {
          const ben = users.find(u => u.id === t.beneficiaryId);
          const fin = window.computeTripFinancials(t);
          const dests = (t.destinations || []).map(d => municipalities.find(m => m.id === d.munId)?.nome || '-').join(', ');
          const included = window.isTripIncludedInCostSummary(t);
          const adjNotes = fin.activeAdjustments.map(a => `${a.codigoAjuste}: ${a.justificativa}`).join(' | ');

          return `
            <tr class="${included ? 'hover:bg-slate-50' : 'bg-rose-50/40 text-slate-400'}">
              <td class="p-3.5 font-mono font-bold ${included ? 'text-slate-900' : 'line-through text-slate-500'}">${t.codigo}</td>
              <td class="p-3.5 font-semibold ${included ? 'text-slate-800' : 'line-through'}">${ben?.nome || '-'}</td>
              <td class="p-3.5 text-slate-600">${ben?.setor || '-'}</td>
              <td class="p-3.5">${dests}</td>
              <td class="p-3.5">${window.formatDateBR(t.startDate)} a ${window.formatDateBR(t.endDate)}</td>
              <td class="p-3.5 text-right ${included ? '' : 'line-through'}">${window.formatBRL(fin.diariasTotal)}</td>
              <td class="p-3.5 text-right ${included ? 'text-amber-800 font-semibold' : 'line-through'}">${window.formatBRL(fin.fuelTotal)}</td>
              <td class="p-3.5 text-right ${included ? 'text-emerald-700 font-bold' : 'line-through'}">
                ${fin.ressarcimentoTotal > 0 ? `<div>+ ${window.formatBRL(fin.ressarcimentoTotal)}</div><div class="text-[10px] font-normal text-slate-500 max-w-[160px] ml-auto truncate" title="${adjNotes}">${adjNotes}</div>` : '—'}
              </td>
              <td class="p-3.5 text-right ${included ? 'text-rose-700 font-bold' : 'line-through'}">
                ${fin.devolucaoTotal > 0 ? `<div>- ${window.formatBRL(fin.devolucaoTotal)}</div><div class="text-[10px] font-normal text-slate-500 max-w-[160px] ml-auto truncate" title="${adjNotes}">${adjNotes}</div>` : '—'}
              </td>
              <td class="p-3.5 text-right font-extrabold ${included ? 'text-slate-900' : 'line-through text-rose-700'}">${window.formatBRL(fin.grandTotal)}</td>
              <td class="p-3.5 text-center">
                ${included
                  ? `<span class="px-2 py-0.5 rounded-full text-[10px] font-extrabold bg-emerald-100 text-emerald-800">${t.status}</span>`
                  : `<div class="flex flex-col items-center gap-0.5">
                       <span class="px-2 py-0.5 rounded-full text-[10px] font-extrabold bg-rose-100 text-rose-800">${t.status}</span>
                       <span class="text-[9px] font-bold text-rose-700 uppercase">Desconsiderada no somatório</span>
                     </div>`
                }
              </td>
            </tr>
          `;
        }).join('') || `<tr><td colspan="11" class="p-6 text-center text-slate-400">Nenhum registro no período selecionado.</td></tr>`;
      }

      const repTfoot = document.getElementById('reports-table-foot');
      if (repTfoot) {
        repTfoot.innerHTML = `
          <tr>
            <td colspan="5" class="p-3.5 text-right uppercase tracking-wider">Totais Consolidados (Somente Válidas):</td>
            <td class="p-3.5 text-right">${window.formatBRL(sumDiarias)}</td>
            <td class="p-3.5 text-right text-amber-300">${window.formatBRL(sumFuel)}</td>
            <td class="p-3.5 text-right text-emerald-300">+ ${window.formatBRL(sumRessarc)}</td>
            <td class="p-3.5 text-right text-rose-300">- ${window.formatBRL(sumDevol)}</td>
            <td class="p-3.5 text-right text-white">${window.formatBRL(sumGrand)}</td>
            <td class="p-3.5 text-center text-[10px] font-semibold text-slate-300">${validTripsCount} válida(s)</td>
          </tr>
        `;
      }
    };

    window.exportReportsCSV = function() {
      const list = window.getFilteredReportTrips();
      const lines = ['Codigo;Beneficiario;Setor;Destinos;Inicio;Fim;Diarias;Combustivel;Ressarcimento (R$);Devolucao (R$);Total Liquido (R$);Status;Considerada no Somatorio'];
      let validDiarias = 0;
      let validFuel = 0;
      let validRessarc = 0;
      let validDevol = 0;
      let validTotal = 0;

      list.forEach(t => {
        const ben = users.find(u => u.id === t.beneficiaryId);
        const fin = window.computeTripFinancials(t);
        const dests = (t.destinations || []).map(d => municipalities.find(m => m.id === d.munId)?.nome || '').join(' / ');
        const included = window.isTripIncludedInCostSummary(t);
        if (included) {
          validDiarias += fin.diariasTotal;
          validFuel += fin.fuelTotal;
          validRessarc += fin.ressarcimentoTotal;
          validDevol += fin.devolucaoTotal;
          validTotal += fin.grandTotal;
        }
        lines.push(`${t.codigo};${ben?.nome || ''};${ben?.setor || ''};${dests};${t.startDate};${t.endDate};${fin.diariasTotal.toFixed(2)};${fin.fuelTotal.toFixed(2)};${fin.ressarcimentoTotal.toFixed(2)};${fin.devolucaoTotal.toFixed(2)};${fin.grandTotal.toFixed(2)};${t.status};${included ? 'SIM' : 'NAO (DESCONSIDERADA)'}`);
      });

      lines.push(`TOTAL GERAL (SOMENTE VALIDAS);;;;;;${validDiarias.toFixed(2)};${validFuel.toFixed(2)};${validRessarc.toFixed(2)};${validDevol.toFixed(2)};${validTotal.toFixed(2)};SOMENTE_VALIDAS;SIM`);

      const blob = new Blob(['\uFEFF' + lines.join('\n')], { type: 'text/csv;charset=utf-8;' });
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = `SisDiarias_Relatorio_Validos_${new Date().toISOString().slice(0, 10)}.csv`;
      a.click();
      window.showToast('Relatório CSV exportado!', 'success');
    };

    // =========================================================================
    // 14. ESPELHO OFICIAL DE IMPRESSÃO / PDF (SOLICITAÇÃO)
    // =========================================================================
    window.openVoucherForTrip = function(tripId) {
      const t = trips.find(x => x.id === tripId);
      if (!t) return;
      const ben = users.find(u => u.id === t.beneficiaryId);
      const veh = vehicles.find(v => v.id === t.vehicleId);
      const fin = window.computeTripFinancials(t);
      const brand = systemConfig.brand;
      const attachmentsList = Array.isArray(t.attachments) ? t.attachments : [];

      const area = document.getElementById('voucher-print-area');
      if (area) {
        area.innerHTML = `
          <div class="flex items-start justify-between border-b-2 border-slate-900 pb-4 gap-4">
            <div class="flex items-center gap-3">
              ${brand.logoDataUrl ? `<img src="${brand.logoDataUrl}" class="w-12 h-12 object-contain border border-slate-200 rounded-lg p-1" alt="Logo" />` : ''}
              <div>
                <div class="text-base font-extrabold uppercase">${brand.companyName}</div>
                <div class="text-[11px] text-slate-600">CNPJ: ${brand.cnpj} • ${brand.address}</div>
                <div class="text-[11px] text-slate-600">${brand.contact}</div>
              </div>
            </div>
            <div class="text-right">
              <div class="text-[10px] font-extrabold uppercase text-slate-500">Solicitação de Diária</div>
              <div class="text-base font-mono font-extrabold text-slate-900">${t.codigo}</div>
              <div class="text-[11px] font-bold mt-0.5">Status: ${t.status}</div>
            </div>
          </div>

          <div class="grid grid-cols-1 sm:grid-cols-2 gap-4 p-4 rounded-xl bg-slate-50 border border-slate-200">
            <div>
              <div class="text-[10px] font-extrabold uppercase text-slate-500">Beneficiário</div>
              <div class="font-bold text-sm text-slate-900">${ben?.nome || '-'}</div>
              <div>CPF: <span class="font-mono">${ben?.cpf || '-'}</span> • Setor: <strong>${ben?.setor || '-'}</strong></div>
            </div>
            <div>
              <div class="text-[10px] font-extrabold uppercase text-slate-500">Dados Bancários & PIX</div>
              <div><strong>${ben?.banco || '-'}</strong> • Ag: <span class="font-mono">${ben?.agencia || '-'}</span> • Conta: <span class="font-mono">${ben?.conta || '-'}</span> (${ben?.tipoConta || '-'})</div>
              <div>PIX (${ben?.tipoChavePix || '-'}): <span class="font-mono font-bold">${ben?.chavePix || '-'}</span></div>
            </div>
            <div>
              <div class="text-[10px] font-extrabold uppercase text-slate-500">Período da Viagem</div>
              <div>Saída: <strong>${window.formatDateBR(t.startDate)}</strong> • Retorno: <strong>${window.formatDateBR(t.endDate)}</strong></div>
            </div>
            <div>
              <div class="text-[10px] font-extrabold uppercase text-slate-500">Deslocamento</div>
              <div>${t.transportMode}${veh ? ` — ${veh.marca} ${veh.modelo} (Placa ${veh.placa})` : ''}</div>
              ${t.routeNote ? `<div class="text-[11px] text-slate-600">Rota: ${t.routeNote}</div>` : ''}
            </div>
          </div>

          <table class="w-full border-collapse border border-slate-300 text-xs">
            <thead class="bg-slate-100 font-extrabold uppercase text-[10px]">
              <tr>
                <th class="border border-slate-300 p-2 text-left">Município Destino (AL)</th>
                <th class="border border-slate-300 p-2 text-center">Meias (1x)</th>
                <th class="border border-slate-300 p-2 text-center">Pernoites (2x)</th>
                <th class="border border-slate-300 p-2 text-right">Subtotal</th>
              </tr>
            </thead>
            <tbody>
              ${(t.destinations || []).map(d => {
                const m = municipalities.find(x => x.id === d.munId);
                const sub = m ? (Number(d.qtdMeia) * Number(m.meiaDiaria)) + (Number(d.qtdPernoite) * Number(m.pernoite)) : 0;
                return `
                  <tr>
                    <td class="border border-slate-300 p-2 font-semibold">${m?.nome || '-'}</td>
                    <td class="border border-slate-300 p-2 text-center">${d.qtdMeia}</td>
                    <td class="border border-slate-300 p-2 text-center">${d.qtdPernoite}</td>
                    <td class="border border-slate-300 p-2 text-right font-semibold">${window.formatBRL(sub)}</td>
                  </tr>
                `;
              }).join('')}
              <tr>
                <td colspan="3" class="border border-slate-300 p-2 font-semibold">Adicional de Combustível Extra (${fin.fuelQuotas} cota(s) x ${window.formatBRL(fin.unitFuel)}) ${t.fuelNote ? `— ${t.fuelNote}` : ''}</td>
                <td class="border border-slate-300 p-2 text-right font-bold">${window.formatBRL(fin.fuelTotal)}</td>
              </tr>
              ${fin.activeAdjustments.map(a => {
                const isRessarc = a.tipo === 'RESSARCIMENTO';
                return `
                  <tr class="${isRessarc ? 'bg-emerald-50/70' : 'bg-rose-50/70'}">
                    <td colspan="3" class="border border-slate-300 p-2 font-semibold ${isRessarc ? 'text-emerald-900' : 'text-rose-900'}">
                      [${a.codigoAjuste}] ${isRessarc ? 'Ressarcimento ao Solicitante (+)' : 'Devolução à Empresa (-)'} — ${a.justificativa}
                    </td>
                    <td class="border border-slate-300 p-2 text-right font-bold ${isRessarc ? 'text-emerald-800' : 'text-rose-800'}">
                      ${isRessarc ? `+ ${window.formatBRL(a.valor)}` : `- ${window.formatBRL(a.valor)}`}
                    </td>
                  </tr>
                `;
              }).join('')}
          <div class="p-3 rounded-xl border border-slate-300 space-y-1">
            <div class="text-[10px] font-extrabold uppercase text-slate-500">Justificativa da Viagem</div>
            <div class="text-slate-900">${t.justification}</div>
          </div>

          <div class="p-3 rounded-xl border border-amber-300 bg-amber-50/50 space-y-1">
            <div class="text-[10px] font-extrabold uppercase text-amber-900">Abastecimento Extra</div>
            <div class="font-semibold text-slate-900">${fin.fuelQuotas} cota(s) x ${window.formatBRL(fin.unitFuel)} = <strong>${window.formatBRL(fin.fuelTotal)}</strong></div>
            <div class="text-[11px] text-slate-700"><strong>Justificativa do Abastecimento Extra:</strong> ${t.fuelNote ? t.fuelNote : 'Não informada.'}</div>
          </div>

          <div class="p-3.5 rounded-xl border border-slate-300 space-y-2">
            <div class="flex items-center justify-between border-b border-slate-200 pb-1.5">
              <span class="font-extrabold uppercase text-[10px] text-slate-700 tracking-wider">Documentos / Arquivos Anexos (${attachmentsList.length})</span>
              <span class="text-[10px] text-slate-500">Comprovantes vinculados ao processo</span>
            </div>
            ${attachmentsList.length > 0 ? `
              <ul class="space-y-1.5">
                ${attachmentsList.map((att, idx) => {
                  const isPdf = String(att.type || '').includes('pdf') || String(att.name || '').toLowerCase().endsWith('.pdf');
                  const typeBadge = isPdf ? 'PDF' : 'IMAGEM';
                  return `
                    <li class="flex items-center justify-between gap-3 py-1 px-2 rounded-lg bg-slate-50 border border-slate-200/80 text-[11px]">
                      <div class="flex items-center gap-2 min-w-0">
                        <span class="font-mono font-bold text-slate-500">${idx + 1}.</span>
                        <span class="px-1.5 py-0.5 rounded bg-slate-200 text-slate-800 text-[9px] font-extrabold uppercase shrink-0">${typeBadge}</span>
                        <span class="font-bold text-slate-900 break-all">${att.name}</span>
                      </div>
                      <span class="font-mono text-[10px] text-slate-600 shrink-0">${att.size || '-'}</span>
                    </li>
                  `;
                }).join('')}
              </ul>
            ` : `
              <div class="text-slate-500 italic py-1">Nenhum documento anexo vinculado a esta solicitação.</div>
            `}
          </div>

          <div class="grid grid-cols-1 sm:grid-cols-2 gap-4 pt-2">
            <div class="p-3 rounded-xl border border-slate-300">
              <div class="font-bold uppercase text-[10px] text-slate-500">Assinatura Eletrônica do Solicitante</div>
              ${t.requesterSignature ? `<div class="font-bold mt-1">${t.requesterSignature.signerName}</div><div>CPF: ${t.requesterSignature.signerCpf} • ${t.requesterSignature.timestamp}</div><div class="font-mono text-[10px] mt-1">${t.requesterSignature.hash}</div>` : '<div class="text-slate-400 mt-1">Pendente de assinatura</div>'}
            </div>
            <div class="p-3 rounded-xl border border-slate-300">
              <div class="font-bold uppercase text-[10px] text-slate-500">Autorização Eletrônica da Diretoria</div>
              ${t.directorApproval ? `<div class="font-bold mt-1">${t.directorApproval.approverName}</div><div>CPF: ${t.directorApproval.approverCpf} • ${t.directorApproval.timestamp}</div><div class="font-mono text-[10px] mt-1">${t.directorApproval.hash}</div>` : '<div class="text-slate-400 mt-1">Aguardando deliberação</div>'}
            </div>
          </div>
        `;
      }

      window.applyDynamicPageOrientation('portrait');
      document.getElementById('calendar-print-area')?.classList.remove('active-print-surface');
      document.getElementById('voucher-print-area')?.classList.add('active-print-surface');
      document.getElementById('voucher-modal')?.classList.remove('hidden');
    };

    window.printVoucherDocument = function() {
      window.applyDynamicPageOrientation('portrait');
      document.getElementById('calendar-print-area')?.classList.remove('active-print-surface');
      document.getElementById('voucher-print-area')?.classList.add('active-print-surface');
      window.print();
    };

    window.closeVoucherModal = function() {
      document.getElementById('voucher-print-area')?.classList.remove('active-print-surface');
      document.getElementById('voucher-modal')?.classList.add('hidden');
    };

    // =========================================================================
    // 15. CADASTROS BASE — CRUD COMPLETO + IMPORTAÇÃO EM LOTE
    // =========================================================================
    window.switchMasterDataTab = function(tab) {
      currentMasterDataTab = tab;
      masterDataSearchQuery = '';
      window.renderMasterDataView();
    };

    window.onMasterDataSearchInput = function(val) {
      masterDataSearchQuery = String(val || '').toLowerCase();
      window.renderMasterDataView(true);
    };

    window.renderMasterDataView = function(preserveFocus = false) {
      document.querySelectorAll('[data-md-tab]').forEach(btn => {
        const active = btn.getAttribute('data-md-tab') === currentMasterDataTab;
        btn.className = `px-4 py-2 rounded-xl text-xs font-bold transition flex items-center gap-1.5 ${active ? 'bg-brand text-white shadow-2xs' : 'text-slate-600 hover:bg-slate-100'}`;
      });

      const container = document.getElementById('master-data-content');
      if (!container) return;
      const q = masterDataSearchQuery;

      if (currentMasterDataTab === 'users') {
        const filteredUsers = users.filter(u =>
          !q || `${u.nome} ${u.cpf} ${u.login} ${u.setor} ${u.banco} ${u.chavePix}`.toLowerCase().includes(q)
        );
        const activeUsersCount = users.filter(u => u.ativo).length;
        container.innerHTML = `
          <div class="space-y-4">
            <div class="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h3 class="text-sm font-extrabold text-slate-900">
                  Usuários, Perfis & Dados Bancários
                  <span class="text-xs font-semibold text-slate-500 ml-1">( ${activeUsersCount} ativos de ${users.length} no total )</span>
                </h3>
                <p class="text-[11px] text-slate-500">Insira, edite, apague colaboradores e gerencie senhas internas com hash SHA-256.</p>
              </div>
              <div class="flex flex-wrap items-center gap-2">
                <input id="md-search-input" type="text" value="${masterDataSearchQuery}" oninput="window.onMasterDataSearchInput(this.value)" placeholder="Buscar por nome, CPF, login ou setor..." class="px-3.5 py-2 rounded-xl border border-slate-300 text-xs w-60" />
                <button type="button" onclick="window.openBatchImportModal('users')" class="px-3.5 py-2 rounded-xl border border-slate-300 hover:bg-slate-50 text-slate-700 text-xs font-bold flex items-center gap-1.5">
                  <i class="fa-solid fa-file-csv text-emerald-700"></i>
                  <span>Importar Lote</span>
                </button>
                <button type="button" onclick="window.openUserEditorModal()" class="px-4 py-2 rounded-xl bg-brand hover:bg-brand-dark text-white text-xs font-bold flex items-center gap-1.5 shadow-xs">
                  <i class="fa-solid fa-user-plus"></i>
                  <span>Novo Usuário</span>
                </button>
              </div>
            </div>

            <div class="overflow-x-auto">
              <table class="w-full text-left border-collapse text-xs">
                <thead class="bg-slate-50 border-b border-slate-200 text-[11px] font-extrabold uppercase text-slate-500">
                  <tr>
                    <th class="p-3">Colaborador / CPF</th>
                    <th class="p-3">Login & Perfil</th>
                    <th class="p-3">Setor</th>
                    <th class="p-3">Banco / Agência / Conta</th>
                    <th class="p-3">Chave PIX</th>
                    <th class="p-3 text-center">Ativo</th>
                    <th class="p-3 text-right">Ações</th>
                  </tr>
                </thead>
                <tbody class="divide-y divide-slate-100">
                  ${filteredUsers.map(u => `
                    <tr class="hover:bg-slate-50">
                      <td class="p-3">
                        <div class="font-bold text-slate-900">${u.nome}</div>
                        <div class="text-[11px] font-mono text-slate-500">${u.cpf} ${u.cargo ? `• ${u.cargo}` : ''}</div>
                      </td>
                      <td class="p-3">
                        <div class="font-mono font-bold text-slate-800">${u.login}</div>
                        <span class="inline-block mt-0.5 px-2 py-0.5 rounded-full text-[10px] font-extrabold uppercase bg-brand-soft text-brand">${window.getRoleLabel(u.nivelAcesso)}</span>
                      </td>
                      <td class="p-3 text-slate-700">${u.setor}</td>
                      <td class="p-3 text-[11px] text-slate-700">
                        <div><strong>${u.banco}</strong> (${u.tipoConta})</div>
                        <div class="font-mono text-slate-500">Ag: ${u.agencia} • Cc: ${u.conta}</div>
                      </td>
                      <td class="p-3 text-[11px]">
                        <span class="text-slate-400 block">${u.tipoChavePix}</span>
                        <span class="font-mono font-bold text-slate-800">${u.chavePix}</span>
                      </td>
                      <td class="p-3 text-center">
                        <button type="button" onclick="window.toggleUserActive('${u.id}')" class="px-2.5 py-0.5 rounded-full text-[10px] font-extrabold ${u.ativo ? 'bg-emerald-100 text-emerald-800' : 'bg-rose-100 text-rose-800'}">
                          ${u.ativo ? 'Sim' : 'Não'}
                        </button>
                      </td>
                      <td class="p-3 text-right whitespace-nowrap space-x-1">
                        <button type="button" onclick="window.openUserEditorModal('${u.id}')" class="px-2.5 py-1.5 rounded-lg border border-slate-300 hover:bg-white font-bold text-slate-700">Editar</button>
                        <button type="button" onclick="window.openQuickResetPassModal('${u.id}')" class="px-2.5 py-1.5 rounded-lg border border-amber-300 bg-amber-50 hover:bg-amber-100 font-bold text-amber-950">Senha</button>
                        <button type="button" onclick="window.requestDeleteRecord('user', '${u.id}')" class="px-2.5 py-1.5 rounded-lg border border-rose-200 bg-rose-50 hover:bg-rose-100 font-bold text-rose-700">Apagar</button>
                      </td>
                    </tr>
                  `).join('') || `<tr><td colspan="7" class="p-6 text-center text-slate-400">Nenhum colaborador encontrado.</td></tr>`}
                </tbody>
              </table>
            </div>
          </div>
        `;
      } else if (currentMasterDataTab === 'municipalities') {
        const filteredMuns = municipalities.filter(m =>
          !q || m.nome.toLowerCase().includes(q)
        );
        const activeMunsCount = municipalities.filter(m => m.ativo).length;
        container.innerHTML = `
          <div class="space-y-4">
            <div class="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h3 class="text-sm font-extrabold text-slate-900">
                  Municípios & Tabela de Diárias — Alagoas
                  <span class="text-xs font-semibold text-slate-500 ml-1">( ${activeMunsCount} ativos de ${municipalities.length} no total )</span>
                </h3>
                <p class="text-[11px] text-slate-500">Insira, edite valores de Meia Diária e Pernoite, importe em lote ou apague municípios da tabela oficial.</p>
              </div>
              <div class="flex flex-wrap items-center gap-2">
                <input id="md-search-input" type="text" value="${masterDataSearchQuery}" oninput="window.onMasterDataSearchInput(this.value)" placeholder="Filtrar município..." class="px-3.5 py-2 rounded-xl border border-slate-300 text-xs w-56" />
                <button type="button" onclick="window.openBatchImportModal('municipalities')" class="px-3.5 py-2 rounded-xl border border-slate-300 hover:bg-slate-50 text-slate-700 text-xs font-bold flex items-center gap-1.5">
                  <i class="fa-solid fa-file-csv text-emerald-700"></i>
                  <span>Importar Lote</span>
                </button>
                <button type="button" onclick="window.openMunicipalityEditorModal()" class="px-4 py-2 rounded-xl bg-brand hover:bg-brand-dark text-white text-xs font-bold flex items-center gap-1.5 shadow-xs">
                  <i class="fa-solid fa-circle-plus"></i>
                  <span>Novo Município</span>
                </button>
              </div>
            </div>

            <div class="overflow-x-auto max-h-[540px]">
              <table class="w-full text-left border-collapse text-xs">
                <thead class="bg-slate-50 border-b border-slate-200 text-[11px] font-extrabold uppercase text-slate-500 sticky top-0">
                  <tr>
                    <th class="p-3">Município</th>
                    <th class="p-3 text-right">Meia Diária</th>
                    <th class="p-3 text-right">Pernoite (2x)</th>
                    <th class="p-3 text-center">Permite Pernoite</th>
                    <th class="p-3 text-center">Ativo</th>
                    <th class="p-3 text-right">Ações</th>
                  </tr>
                </thead>
                <tbody class="divide-y divide-slate-100">
                  ${filteredMuns.map(m => `
                    <tr class="hover:bg-slate-50">
                      <td class="p-3 font-bold text-slate-900">${m.nome}</td>
                      <td class="p-3 text-right font-semibold text-slate-800">${window.formatBRL(m.meiaDiaria)}</td>
                      <td class="p-3 text-right font-bold text-brand">${window.formatBRL(m.pernoite)}</td>
                      <td class="p-3 text-center">
                        <span class="px-2 py-0.5 rounded-full text-[10px] font-bold ${m.permitePernoite ? 'bg-blue-50 text-blue-700' : 'bg-amber-50 text-amber-800'}">
                          ${m.permitePernoite ? 'Sim' : 'Não (Entorno)'}
                        </span>
                      </td>
                      <td class="p-3 text-center">
                        <button type="button" onclick="window.toggleMunicipalityActive('${m.id}')" class="px-2.5 py-0.5 rounded-full text-[10px] font-extrabold ${m.ativo ? 'bg-emerald-100 text-emerald-800' : 'bg-rose-100 text-rose-800'}">
                          ${m.ativo ? 'Sim' : 'Não'}
                        </button>
                      </td>
                      <td class="p-3 text-right whitespace-nowrap space-x-1">
                        <button type="button" onclick="window.openMunicipalityEditorModal('${m.id}')" class="px-2.5 py-1.5 rounded-lg border border-slate-300 hover:bg-white font-bold text-slate-700">Editar</button>
                        <button type="button" onclick="window.requestDeleteRecord('municipality', '${m.id}')" class="px-2.5 py-1.5 rounded-lg border border-rose-200 bg-rose-50 hover:bg-rose-100 font-bold text-rose-700">Apagar</button>
                      </td>
                    </tr>
                  `).join('') || `<tr><td colspan="6" class="p-6 text-center text-slate-400">Nenhum município encontrado.</td></tr>`}
                </tbody>
              </table>
            </div>
          </div>
        `;
      } else if (currentMasterDataTab === 'sectors') {
        const filteredSectors = sectors.filter(s =>
          !q || `${s.sigla || ''} ${s.descricao}`.toLowerCase().includes(q)
        );
        const activeSectorsCount = sectors.filter(s => s.ativo).length;
        container.innerHTML = `
          <div class="space-y-4">
            <div class="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h3 class="text-sm font-extrabold text-slate-900">
                  Setores / Departamentos
                  <span class="text-xs font-semibold text-slate-500 ml-1">( ${activeSectorsCount} ativos de ${sectors.length} no total )</span>
                </h3>
                <p class="text-[11px] text-slate-500">Insira, edite, importe em lote ou remova setores organizacionais.</p>
              </div>
              <div class="flex flex-wrap items-center gap-2">
                <input id="md-search-input" type="text" value="${masterDataSearchQuery}" oninput="window.onMasterDataSearchInput(this.value)" placeholder="Buscar setor..." class="px-3.5 py-2 rounded-xl border border-slate-300 text-xs w-56" />
                <button type="button" onclick="window.openBatchImportModal('sectors')" class="px-3.5 py-2 rounded-xl border border-slate-300 hover:bg-slate-50 text-slate-700 text-xs font-bold flex items-center gap-1.5">
                  <i class="fa-solid fa-file-csv text-emerald-700"></i>
                  <span>Importar Lote</span>
                </button>
                <button type="button" onclick="window.openSectorEditorModal()" class="px-4 py-2 rounded-xl bg-brand hover:bg-brand-dark text-white text-xs font-bold flex items-center gap-1.5 shadow-xs">
                  <i class="fa-solid fa-circle-plus"></i>
                  <span>Novo Setor</span>
                </button>
              </div>
            </div>

            <div class="overflow-x-auto">
              <table class="w-full text-left border-collapse text-xs">
                <thead class="bg-slate-50 border-b border-slate-200 text-[11px] font-extrabold uppercase text-slate-500">
                  <tr>
                    <th class="p-3">Sigla</th>
                    <th class="p-3">Descrição do Setor</th>
                    <th class="p-3 text-center">Colaboradores Vinculados</th>
                    <th class="p-3 text-center">Ativo</th>
                    <th class="p-3 text-right">Ações</th>
                  </tr>
                </thead>
                <tbody class="divide-y divide-slate-100">
                  ${filteredSectors.map(s => {
                    const linkedCount = users.filter(u => u.setor === s.descricao).length;
                    return `
                      <tr class="hover:bg-slate-50">
                        <td class="p-3 font-mono font-bold text-brand">${s.sigla || '-'}</td>
                        <td class="p-3 font-bold text-slate-900">${s.descricao}</td>
                        <td class="p-3 text-center font-semibold text-slate-600">${linkedCount}</td>
                        <td class="p-3 text-center">
                          <button type="button" onclick="window.toggleSectorActive('${s.id}')" class="px-2.5 py-0.5 rounded-full text-[10px] font-extrabold ${s.ativo ? 'bg-emerald-100 text-emerald-800' : 'bg-rose-100 text-rose-800'}">
                            ${s.ativo ? 'Sim' : 'Não'}
                          </button>
                        </td>
                        <td class="p-3 text-right whitespace-nowrap space-x-1">
                          <button type="button" onclick="window.openSectorEditorModal('${s.id}')" class="px-2.5 py-1.5 rounded-lg border border-slate-300 hover:bg-white font-bold text-slate-700">Editar</button>
                          <button type="button" onclick="window.requestDeleteRecord('sector', '${s.id}')" class="px-2.5 py-1.5 rounded-lg border border-rose-200 bg-rose-50 hover:bg-rose-100 font-bold text-rose-700">Apagar</button>
                        </td>
                      </tr>
                    `;
                  }).join('') || `<tr><td colspan="5" class="p-6 text-center text-slate-400">Nenhum setor encontrado.</td></tr>`}
                </tbody>
              </table>
            </div>
          </div>
        `;
      } else if (currentMasterDataTab === 'vehicles') {
        const filteredVehicles = vehicles.filter(v =>
          !q || `${v.marca} ${v.modelo} ${v.placa} ${v.chassi} ${v.combustivel}`.toLowerCase().includes(q)
        );
        const activeVehiclesCount = vehicles.filter(v => v.ativo).length;
        container.innerHTML = `
          <div class="space-y-4">
            <div class="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h3 class="text-sm font-extrabold text-slate-900">
                  Veículos — Frota Oficial
                  <span class="text-xs font-semibold text-slate-500 ml-1">( ${activeVehiclesCount} ativos de ${vehicles.length} no total )</span>
                </h3>
                <p class="text-[11px] text-slate-500">Insira, edite, importe em lote ou apague veículos oficiais disponíveis para deslocamento.</p>
              </div>
              <div class="flex flex-wrap items-center gap-2">
                <input id="md-search-input" type="text" value="${masterDataSearchQuery}" oninput="window.onMasterDataSearchInput(this.value)" placeholder="Buscar por placa, modelo ou chassi..." class="px-3.5 py-2 rounded-xl border border-slate-300 text-xs w-56" />
                <button type="button" onclick="window.openBatchImportModal('vehicles')" class="px-3.5 py-2 rounded-xl border border-slate-300 hover:bg-slate-50 text-slate-700 text-xs font-bold flex items-center gap-1.5">
                  <i class="fa-solid fa-file-csv text-emerald-700"></i>
                  <span>Importar Lote</span>
                </button>
                <button type="button" onclick="window.openVehicleEditorModal()" class="px-4 py-2 rounded-xl bg-brand hover:bg-brand-dark text-white text-xs font-bold flex items-center gap-1.5 shadow-xs">
                  <i class="fa-solid fa-circle-plus"></i>
                  <span>Novo Veículo</span>
                </button>
              </div>
            </div>

            <div class="overflow-x-auto">
              <table class="w-full text-left border-collapse text-xs">
                <thead class="bg-slate-50 border-b border-slate-200 text-[11px] font-extrabold uppercase text-slate-500">
                  <tr>
                    <th class="p-3">Marca / Modelo</th>
                    <th class="p-3">Placa</th>
                    <th class="p-3">Chassi</th>
                    <th class="p-3">Combustível</th>
                    <th class="p-3 text-center">Ativo</th>
                    <th class="p-3 text-right">Ações</th>
                  </tr>
                </thead>
                <tbody class="divide-y divide-slate-100">
                  ${filteredVehicles.map(v => `
                    <tr class="hover:bg-slate-50">
                      <td class="p-3 font-bold text-slate-900">${v.marca} ${v.modelo}</td>
                      <td class="p-3 font-mono font-extrabold text-brand">${v.placa}</td>
                      <td class="p-3 font-mono text-slate-600">${v.chassi}</td>
                      <td class="p-3 font-semibold text-slate-700">${v.combustivel}</td>
                      <td class="p-3 text-center">
                        <button type="button" onclick="window.toggleVehicleActive('${v.id}')" class="px-2.5 py-0.5 rounded-full text-[10px] font-extrabold ${v.ativo ? 'bg-emerald-100 text-emerald-800' : 'bg-rose-100 text-rose-800'}">
                          ${v.ativo ? 'Sim' : 'Não'}
                        </button>
                      </td>
                      <td class="p-3 text-right whitespace-nowrap space-x-1">
                        <button type="button" onclick="window.openVehicleEditorModal('${v.id}')" class="px-2.5 py-1.5 rounded-lg border border-slate-300 hover:bg-white font-bold text-slate-700">Editar</button>
                        <button type="button" onclick="window.requestDeleteRecord('vehicle', '${v.id}')" class="px-2.5 py-1.5 rounded-lg border border-rose-200 bg-rose-50 hover:bg-rose-100 font-bold text-rose-700">Apagar</button>
                      </td>
                    </tr>
                  `).join('') || `<tr><td colspan="6" class="p-6 text-center text-slate-400">Nenhum veículo encontrado.</td></tr>`}
                </tbody>
              </table>
            </div>
          </div>
        `;
      }

      if (preserveFocus) {
        const inp = document.getElementById('md-search-input');
        if (inp) {
          inp.focus();
          inp.setSelectionRange(inp.value.length, inp.value.length);
        }
      }
    };

    // --- IMPORTAÇÃO EM LOTE VIA CSV + PLANILHA MODELO ---
    const BATCH_TEMPLATES = {
      municipalities: {
        title: 'Importação em Lote — Municípios (AL)',
        header: 'nome;meia_diaria;pernoite;permite_pernoite;ativo',
        sample: 'PILAR;90.00;0.00;NAO;SIM\nMARAGOGI;140.00;280.00;SIM;SIM'
      },
      sectors: {
        title: 'Importação em Lote — Setores',
        header: 'sigla;descricao;ativo',
        sample: 'FIN;FINANCEIRO E CONTABILIDADE;SIM\nJUR;ASSESSORIA JURIDICA;SIM'
      },
      vehicles: {
        title: 'Importação em Lote — Veículos da Frota',
        header: 'marca;modelo;placa;chassi;combustivel;ativo',
        sample: 'Chevrolet;S10 LTZ;QLE-7A11;9BG148RK0MC123456;Diesel S10;SIM'
      },
      users: {
        title: 'Importação em Lote — Usuários & Dados Bancários',
        header: 'nome;cpf;login;setor;cargo;nivel_acesso;banco;agencia;conta;tipo_conta;tipo_pix;chave_pix;ativo',
        sample: 'ANA PAULA SILVA;555.666.777-88;anapaula;ENGENHARIA E OBRAS;Engenheira Civil;usuario;Banco do Brasil;0013-2;88412-9;Conta Corrente;CPF;555.666.777-88;SIM'
      }
    };

    window.openBatchImportModal = function(entityKey) {
      currentBatchEntity = BATCH_TEMPLATES[entityKey] ? entityKey : 'municipalities';
      const tpl = BATCH_TEMPLATES[currentBatchEntity];
      const titleEl = document.querySelector('#bim-title span');
      if (titleEl) titleEl.textContent = tpl.title;
      const prevEl = document.getElementById('bim-template-preview');
      if (prevEl) prevEl.textContent = `${tpl.header}  |  Exemplo: ${tpl.sample.replace(/\n/g, ' / ')}`;
      const txtEl = document.getElementById('bim-csv-text');
      const fileEl = document.getElementById('bim-file-input');
      const resBox = document.getElementById('bim-result-box');
      if (txtEl) txtEl.value = `${tpl.header}\n${tpl.sample}`;
      if (fileEl) fileEl.value = '';
      if (resBox) {
        resBox.classList.add('hidden');
        resBox.textContent = '';
      }
      document.getElementById('batch-import-modal')?.classList.remove('hidden');
    };

    window.closeBatchImportModal = function() {
      document.getElementById('batch-import-modal')?.classList.add('hidden');
    };

    window.downloadBatchTemplateCSV = function() {
      const tpl = BATCH_TEMPLATES[currentBatchEntity] || BATCH_TEMPLATES.municipalities;
      const content = `${tpl.header}\n${tpl.sample}\n`;
      const blob = new Blob(['\uFEFF' + content], { type: 'text/csv;charset=utf-8;' });
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = `Modelo_Importacao_${currentBatchEntity}.csv`;
      a.click();
      window.showToast('Planilha modelo CSV baixada!', 'success');
    };

    window.handleBatchCSVFile = function(e) {
      const file = e.target?.files?.[0];
      if (!file) return;
      const reader = new FileReader();
      reader.onload = ev => {
        const txtEl = document.getElementById('bim-csv-text');
        if (txtEl) txtEl.value = String(ev.target?.result || '');
      };
      reader.readAsText(file, 'UTF-8');
    };

    window.parseBoolPT = function(val, defaultVal = true) {
      const s = String(val || '').trim().toLowerCase();
      if (!s) return defaultVal;
      if (['sim', 's', 'true', '1', 'ativo', 'yes'].includes(s)) return true;
      if (['nao', 'não', 'n', 'false', '0', 'inativo', 'no'].includes(s)) return false;
      return defaultVal;
    };

    window.parseNumBR = function(val, defaultVal = 0) {
      const cleaned = String(val || '').trim().replace(/\s+/g, '');
      if (!cleaned) return defaultVal;
      const normalized = cleaned.includes(',') && !cleaned.includes('.')
        ? cleaned.replace(',', '.')
        : cleaned.replace(/\.(?=\d{3}(?:,|$))/g, '').replace(',', '.');
      const num = Number(normalized);
      return Number.isFinite(num) ? num : defaultVal;
    };

    window.processBatchImport = function() {
      const rawText = String(document.getElementById('bim-csv-text')?.value || '').trim();
      const resBox = document.getElementById('bim-result-box');
      if (!rawText) {
        window.showToast('Forneça ou cole o conteúdo CSV para importar.', 'warning');
        return;
      }

      const lines = rawText.split(/\r?\n/).map(l => l.trim()).filter(Boolean);
      if (lines.length === 0) return;

      const sep = lines[0].includes(';') ? ';' : ',';
      const firstCols = lines[0].split(sep).map(c => c.trim().toLowerCase());
      const hasHeader = firstCols.includes('nome') || firstCols.includes('descricao') || firstCols.includes('placa');
      const dataLines = hasHeader ? lines.slice(1) : lines;

      let added = 0;
      let updated = 0;

      if (currentBatchEntity === 'municipalities') {
        dataLines.forEach((line, idx) => {
          const cols = line.split(sep).map(c => c.trim());
          const nome = (cols[0] || '').toUpperCase();
          if (!nome) return;
          const meia = window.parseNumBR(cols[1], 120);
          const pernoite = window.parseNumBR(cols[2], meia * 2);
          const permitePernoite = window.parseBoolPT(cols[3], pernoite > 0);
          const ativo = window.parseBoolPT(cols[4], true);

          const existing = municipalities.find(m => m.nome.toUpperCase() === nome);
          if (existing) {
            existing.meiaDiaria = meia;
            existing.pernoite = pernoite;
            existing.permitePernoite = permitePernoite;
            existing.ativo = ativo;
            updated++;
          } else {
            municipalities.push({
              id: `m-imp-${Date.now()}-${idx}`,
              nome,
              meiaDiaria: meia,
              pernoite,
              permitePernoite,
              ativo
            });
            added++;
          }
        });
        municipalities.sort((a, b) => a.nome.localeCompare(b.nome, 'pt-BR'));
      } else if (currentBatchEntity === 'sectors') {
        dataLines.forEach((line, idx) => {
          const cols = line.split(sep).map(c => c.trim());
          const sigla = (cols[0] || '').toUpperCase();
          const descricao = (cols[1] || cols[0] || '').toUpperCase();
          if (!descricao) return;
          const ativo = window.parseBoolPT(cols[2], true);

          const existing = sectors.find(s => s.descricao.toUpperCase() === descricao);
          if (existing) {
            existing.sigla = sigla || existing.sigla;
            existing.ativo = ativo;
            updated++;
          } else {
            sectors.push({
              id: `s-imp-${Date.now()}-${idx}`,
              sigla,
              descricao,
              ativo
            });
            added++;
          }
        });
      } else if (currentBatchEntity === 'vehicles') {
        dataLines.forEach((line, idx) => {
          const cols = line.split(sep).map(c => c.trim());
          const marca = cols[0] || 'Marca';
          const modelo = cols[1] || 'Modelo';
          const placa = (cols[2] || '').toUpperCase();
          if (!placa) return;
          const chassi = (cols[3] || `CHASSI-${Date.now()}-${idx}`).toUpperCase();
          const combustivel = cols[4] || 'Flex';
          const ativo = window.parseBoolPT(cols[5], true);

          const existing = vehicles.find(v => v.placa.toUpperCase() === placa);
          if (existing) {
            existing.marca = marca;
            existing.modelo = modelo;
            existing.chassi = chassi;
            existing.combustivel = combustivel;
            existing.ativo = ativo;
            updated++;
          } else {
            vehicles.push({
              id: `v-imp-${Date.now()}-${idx}`,
              marca,
              modelo,
              placa,
              chassi,
              combustivel,
              ativo
            });
            added++;
          }
        });
      } else if (currentBatchEntity === 'users') {
        const defaultHash = window.sha256Sync('123456');
        dataLines.forEach((line, idx) => {
          const cols = line.split(sep).map(c => c.trim());
          const nome = (cols[0] || '').toUpperCase();
          const cpf = cols[1] || '';
          const login = (cols[2] || '').toLowerCase();
          if (!nome || !login) return;
          const setor = (cols[3] || 'TI & SISTEMAS').toUpperCase();
          const cargo = cols[4] || 'Colaborador';
          const rawRole = (cols[5] || 'usuario').toLowerCase();
          const nivelAcesso = ['administrador', 'gestor', 'diretoria', 'usuario'].includes(rawRole) ? rawRole : 'usuario';
          const banco = cols[6] || 'Banco do Brasil';
          const agencia = cols[7] || '0001-0';
          const conta = cols[8] || '00000-0';
          const tipoConta = cols[9] || 'Conta Corrente';
          const tipoChavePix = cols[10] || 'CPF';
          const chavePix = cols[11] || cpf;
          const ativo = window.parseBoolPT(cols[12], true);

          const existing = users.find(u => u.login.toLowerCase() === login);
          if (existing) {
            existing.nome = nome;
            existing.cpf = cpf || existing.cpf;
            existing.setor = setor;
            existing.cargo = cargo;
            existing.nivelAcesso = nivelAcesso;
            existing.banco = banco;
            existing.agencia = agencia;
            existing.conta = conta;
            existing.tipoConta = tipoConta;
            existing.tipoChavePix = tipoChavePix;
            existing.chavePix = chavePix;
            existing.ativo = ativo;
            updated++;
          } else {
            users.push({
              id: `u-imp-${Date.now()}-${idx}`,
              nome,
              cpf,
              login,
              email: `${login}@empresa.al.gov.br`,
              setor,
              cargo,
              nivelAcesso,
              ativo,
              senhaHash: defaultHash,
              banco,
              agencia,
              conta,
              tipoConta,
              tipoChavePix,
              chavePix
            });
            added++;
          }
        });
      }

      window.saveDB();
      window.renderMasterDataView();
      if (resBox) {
        resBox.className = 'p-3 rounded-xl border border-emerald-200 bg-emerald-50 text-emerald-900 font-semibold';
        resBox.textContent = `Importação concluída: ${added} novo(s) registro(s) adicionado(s) e ${updated} atualizado(s).`;
        resBox.classList.remove('hidden');
      }
      window.showToast(`Lote processado: ${added} adicionado(s), ${updated} atualizado(s).`, 'success');
    };

    // --- CRUD USUÁRIOS ---
    window.toggleUserActive = function(userId) {
      const u = users.find(x => x.id === userId);
      if (!u) return;
      if (u.id === currentUser.id) {
        window.showToast('Você não pode inativar o próprio usuário logado.', 'error');
        return;
      }
      u.ativo = !u.ativo;
      window.saveDB();
      window.renderMasterDataView();
      window.showToast(`Status de ${u.nome} alterado para ${u.ativo ? 'Ativo' : 'Inativo'}.`, 'info');
    };

    window.openUserEditorModal = function(userId = null) {
      const u = userId ? users.find(x => x.id === userId) : null;
      document.getElementById('uem-id').value = u ? u.id : '';
      const titleSpan = document.querySelector('#uem-title span');
      if (titleSpan) titleSpan.textContent = u ? `Editar Colaborador: ${u.nome}` : 'Novo Colaborador';

      const secSel = document.getElementById('uem-setor');
      if (secSel) secSel.innerHTML = sectors.map(s => `<option value="${s.descricao}">${s.descricao}</option>`).join('');

      document.getElementById('uem-nome').value = u ? u.nome : '';
      document.getElementById('uem-cpf').value = u ? u.cpf : '';
      document.getElementById('uem-login').value = u ? u.login : '';
      document.getElementById('uem-nivel').value = u ? u.nivelAcesso : 'usuario';
      document.getElementById('uem-ativo').value = u ? String(u.ativo) : 'true';
      if (u?.setor && secSel) secSel.value = u.setor;
      document.getElementById('uem-cargo').value = u?.cargo || '';

      document.getElementById('uem-password').value = '';
      if (u) {
        document.getElementById('uem-pass-section-title').textContent = '2. Redefinir Senha (Opcional na Edição)';
        document.getElementById('uem-pass-hint').textContent = 'Deixe em branco para manter a senha atual ou digite uma nova senha (mín. 6 caracteres).';
      } else {
        document.getElementById('uem-pass-section-title').textContent = '2. Senha Inicial de Acesso *';
        document.getElementById('uem-pass-hint').textContent = 'Obrigatória no cadastro (mín. 6 caracteres). Gravada em hash SHA-256.';
      }

      document.getElementById('uem-banco').value = u?.banco || '';
      document.getElementById('uem-agencia').value = u?.agencia || '';
      document.getElementById('uem-conta').value = u?.conta || '';
      document.getElementById('uem-tipo-conta').value = u?.tipoConta || 'Conta Corrente';
      document.getElementById('uem-tipo-pix').value = u?.tipoChavePix || 'CPF';
      document.getElementById('uem-pix').value = u?.chavePix || '';

      document.getElementById('user-editor-modal')?.classList.remove('hidden');
    };

    window.closeUserEditorModal = function() {
      document.getElementById('user-editor-modal')?.classList.add('hidden');
    };

    window.generateRandomPassword = function(len = 8) {
      const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghjkmnpqrstuvwxyz23456789@#';
      let out = '';
      for (let i = 0; i < len; i++) out += chars[Math.floor(Math.random() * chars.length)];
      return out;
    };

    window.generateTempPasswordForUserModal = function() {
      const inp = document.getElementById('uem-password');
      if (inp) inp.value = window.generateRandomPassword(8);
    };

    window.copyTextFallback = function(text) {
      const ta = document.createElement('textarea');
      ta.value = text;
      document.body.appendChild(ta);
      ta.select();
      try {
        document.execCommand('copy');
        window.showToast('Senha copiada para a área de transferência!', 'success');
      } catch (e) {
        window.showToast('Copie manualmente a senha exibida no campo.', 'info');
      }
      document.body.removeChild(ta);
    };

    window.copyUserModalPassword = function() {
      const val = document.getElementById('uem-password')?.value || '';
      if (!val) {
        window.showToast('Gere ou digite uma senha antes de copiar.', 'warning');
        return;
      }
      window.copyTextFallback(val);
    };

    window.saveUserFromModal = function(e) {
      if (e && e.preventDefault) e.preventDefault();
      const id = document.getElementById('uem-id').value;
      const nome = document.getElementById('uem-nome').value.trim().toUpperCase();
      const cpf = document.getElementById('uem-cpf').value.trim();
      const login = document.getElementById('uem-login').value.trim().toLowerCase();
      const nivelAcesso = document.getElementById('uem-nivel').value;
      const ativo = document.getElementById('uem-ativo').value === 'true';
      const setor = document.getElementById('uem-setor').value;
      const cargo = document.getElementById('uem-cargo').value.trim();
      const plainPass = document.getElementById('uem-password').value;

      const banco = document.getElementById('uem-banco').value.trim();
      const agencia = document.getElementById('uem-agencia').value.trim();
      const conta = document.getElementById('uem-conta').value.trim();
      const tipoConta = document.getElementById('uem-tipo-conta').value;
      const tipoChavePix = document.getElementById('uem-tipo-pix').value;
      const chavePix = document.getElementById('uem-pix').value.trim();

      if (users.some(u => u.id !== id && u.login.toLowerCase() === login)) {
        window.showToast('Já existe outro colaborador utilizando este login.', 'error');
        return;
      }

      if (!id && plainPass.length < 6) {
        window.showToast('Informe uma senha inicial com pelo menos 6 caracteres.', 'error');
        return;
      }
      if (id && plainPass && plainPass.length < 6) {
        window.showToast('A nova senha deve conter pelo menos 6 caracteres.', 'error');
        return;
      }

      const newHash = plainPass ? window.sha256Sync(plainPass) : null;

      if (id) {
        const idx = users.findIndex(u => u.id === id);
        if (idx >= 0) {
          users[idx] = {
            ...users[idx],
            nome,
            cpf,
            login,
            nivelAcesso,
            ativo,
            setor,
            cargo,
            senhaHash: newHash || users[idx].senhaHash,
            banco,
            agencia,
            conta,
            tipoConta,
            tipoChavePix,
            chavePix
          };
          if (currentUser.id === id) {
            currentUser = users[idx];
            window.syncShellWithUserAndPermissions();
          }
        }
        window.showToast(`Cadastro de ${nome} atualizado!`, 'success');
      } else {
        users.push({
          id: 'u-' + Date.now(),
          nome,
          cpf,
          login,
          email: `${login}@empresa.al.gov.br`,
          nivelAcesso,
          ativo,
          setor,
          cargo,
          senhaHash: newHash,
          banco,
          agencia,
          conta,
          tipoConta,
          tipoChavePix,
          chavePix
        });
        window.showToast(`Colaborador ${nome} cadastrado com sucesso!`, 'success');
      }

      window.saveDB();
      window.closeUserEditorModal();
      window.renderMasterDataView();
    };

    window.openQuickResetPassModal = function(userId) {
      const u = users.find(x => x.id === userId);
      if (!u) return;
      document.getElementById('qrp-user-id').value = u.id;
      document.getElementById('qrp-user-info').innerHTML = `<strong>Colaborador:</strong> ${u.nome}<br><strong>Login:</strong> ${u.login} • <strong>CPF:</strong> ${u.cpf}`;
      document.getElementById('qrp-new-pass').value = window.generateRandomPassword(8);
      document.getElementById('quick-reset-pass-modal')?.classList.remove('hidden');
    };

    window.closeQuickResetPassModal = function() {
      document.getElementById('quick-reset-pass-modal')?.classList.add('hidden');
    };

    window.generateTempPasswordForQuickReset = function() {
      const inp = document.getElementById('qrp-new-pass');
      if (inp) inp.value = window.generateRandomPassword(8);
    };

    window.copyQuickResetPassword = function() {
      window.copyTextFallback(document.getElementById('qrp-new-pass')?.value || '');
    };

    window.confirmQuickResetPassword = function(e) {
      if (e && e.preventDefault) e.preventDefault();
      const userId = document.getElementById('qrp-user-id').value;
      const newPass = document.getElementById('qrp-new-pass').value;
      if (newPass.length < 6) {
        window.showToast('A senha deve ter no mínimo 6 caracteres.', 'error');
        return;
      }
      const u = users.find(x => x.id === userId);
      if (!u) return;
      u.senhaHash = window.sha256Sync(newPass);
      if (currentUser.id === u.id) currentUser.senhaHash = u.senhaHash;
      window.saveDB();
      window.closeQuickResetPassModal();
      window.showToast(`Senha de ${u.nome} redefinida com sucesso!`, 'success');
    };

    // --- CRUD MUNICÍPIOS (SEM ATRIBUTO ÁREA) ---
    window.toggleMunicipalityActive = function(munId) {
      const m = municipalities.find(x => x.id === munId);
      if (!m) return;
      m.ativo = !m.ativo;
      window.saveDB();
      window.renderMasterDataView();
      window.showToast(`Município ${m.nome} ${m.ativo ? 'ativado' : 'inativado'}.`, 'info');
    };

    window.openMunicipalityEditorModal = function(munId = null) {
      const m = munId ? municipalities.find(x => x.id === munId) : null;
      document.getElementById('mem-id').value = m ? m.id : '';
      const titleSpan = document.querySelector('#mem-title span');
      if (titleSpan) titleSpan.textContent = m ? `Editar Município: ${m.nome}` : 'Novo Município (Tabela AL)';
      document.getElementById('mem-nome').value = m ? m.nome : '';
      document.getElementById('mem-meia').value = m ? Number(m.meiaDiaria).toFixed(2) : '120.00';
      document.getElementById('mem-pernoite').value = m ? Number(m.pernoite).toFixed(2) : '240.00';
      document.getElementById('mem-permite-pernoite').value = m ? String(m.permitePernoite) : 'true';
      document.getElementById('mem-ativo').value = m ? String(m.ativo) : 'true';
      document.getElementById('municipality-editor-modal')?.classList.remove('hidden');
    };

    window.closeMunicipalityEditorModal = function() {
      document.getElementById('municipality-editor-modal')?.classList.add('hidden');
    };

    window.onMunicipalityMeiaInput = function() {
      const meia = Number(document.getElementById('mem-meia')?.value || 0);
      document.getElementById('mem-pernoite').value = (meia * 2).toFixed(2);
    };

    window.onMunicipalityPermitePernoiteChange = function() {
      const meia = Number(document.getElementById('mem-meia')?.value || 0);
      document.getElementById('mem-pernoite').value = (meia * 2).toFixed(2);
    };

    window.saveMunicipalityFromModal = function(e) {
      if (e && e.preventDefault) e.preventDefault();
      const id = document.getElementById('mem-id').value;
      const nome = document.getElementById('mem-nome').value.trim().toUpperCase();
      const meiaDiaria = Number(document.getElementById('mem-meia').value || 0);
      const pernoite = Number(document.getElementById('mem-pernoite').value || 0);
      const permitePernoite = document.getElementById('mem-permite-pernoite').value === 'true';
      const ativo = document.getElementById('mem-ativo').value === 'true';

      if (municipalities.some(m => m.id !== id && m.nome.toUpperCase() === nome)) {
        window.showToast('Já existe um município cadastrado com este nome.', 'error');
        return;
      }

      if (id) {
        const idx = municipalities.findIndex(m => m.id === id);
        if (idx >= 0) {
          municipalities[idx] = { ...municipalities[idx], nome, meiaDiaria, pernoite, permitePernoite, ativo };
        }
        window.showToast(`Município ${nome} atualizado!`, 'success');
      } else {
        municipalities.push({
          id: 'm-' + Date.now(),
          nome,
          meiaDiaria,
          pernoite,
          permitePernoite,
          ativo
        });
        municipalities.sort((a, b) => a.nome.localeCompare(b.nome, 'pt-BR'));
        window.showToast(`Município ${nome} cadastrado!`, 'success');
      }

      window.saveDB();
      window.closeMunicipalityEditorModal();
      window.renderMasterDataView();
    };

    // --- CRUD SETORES ---
    window.toggleSectorActive = function(secId) {
      const s = sectors.find(x => x.id === secId);
      if (!s) return;
      s.ativo = !s.ativo;
      window.saveDB();
      window.renderMasterDataView();
      window.showToast(`Setor ${s.descricao} ${s.ativo ? 'ativado' : 'inativado'}.`, 'info');
    };

    window.openSectorEditorModal = function(secId = null) {
      const s = secId ? sectors.find(x => x.id === secId) : null;
      document.getElementById('sem-id').value = s ? s.id : '';
      const titleSpan = document.querySelector('#sem-title span');
      if (titleSpan) titleSpan.textContent = s ? `Editar Setor: ${s.descricao}` : 'Novo Setor';
      document.getElementById('sem-sigla').value = s?.sigla || '';
      document.getElementById('sem-descricao').value = s?.descricao || '';
      document.getElementById('sem-ativo').value = s ? String(s.ativo) : 'true';
      document.getElementById('sector-editor-modal')?.classList.remove('hidden');
    };

    window.closeSectorEditorModal = function() {
      document.getElementById('sector-editor-modal')?.classList.add('hidden');
    };

    window.saveSectorFromModal = function(e) {
      if (e && e.preventDefault) e.preventDefault();
      const id = document.getElementById('sem-id').value;
      const sigla = document.getElementById('sem-sigla').value.trim().toUpperCase();
      const descricao = document.getElementById('sem-descricao').value.trim().toUpperCase();
      const ativo = document.getElementById('sem-ativo').value === 'true';

      if (sectors.some(s => s.id !== id && s.descricao.toUpperCase() === descricao)) {
        window.showToast('Já existe um setor cadastrado com esta descrição.', 'error');
        return;
      }

      if (id) {
        const idx = sectors.findIndex(s => s.id === id);
        if (idx >= 0) {
          const oldDesc = sectors[idx].descricao;
          sectors[idx] = { ...sectors[idx], sigla, descricao, ativo };
          users.forEach(u => {
            if (u.setor === oldDesc) u.setor = descricao;
          });
        }
        window.showToast(`Setor ${descricao} atualizado!`, 'success');
      } else {
        sectors.push({
          id: 's-' + Date.now(),
          sigla,
          descricao,
          ativo
        });
        window.showToast(`Setor ${descricao} cadastrado!`, 'success');
      }

      window.saveDB();
      window.closeSectorEditorModal();
      window.renderMasterDataView();
    };

    // --- CRUD VEÍCULOS ---
    window.toggleVehicleActive = function(vehId) {
      const v = vehicles.find(x => x.id === vehId);
      if (!v) return;
      v.ativo = !v.ativo;
      window.saveDB();
      window.renderMasterDataView();
      window.showToast(`Veículo ${v.placa} ${v.ativo ? 'ativado' : 'inativado'}.`, 'info');
    };

    window.openVehicleEditorModal = function(vehId = null) {
      const v = vehId ? vehicles.find(x => x.id === vehId) : null;
      document.getElementById('vem-id').value = v ? v.id : '';
      const titleSpan = document.querySelector('#vem-title span');
      if (titleSpan) titleSpan.textContent = v ? `Editar Veículo: ${v.placa}` : 'Novo Veículo da Frota';
      document.getElementById('vem-marca').value = v?.marca || '';
      document.getElementById('vem-modelo').value = v?.modelo || '';
      document.getElementById('vem-placa').value = v?.placa || '';
      document.getElementById('vem-chassi').value = v?.chassi || '';
      document.getElementById('vem-combustivel').value = v?.combustivel || 'Flex';
      document.getElementById('vem-ativo').value = v ? String(v.ativo) : 'true';
      document.getElementById('vehicle-editor-modal')?.classList.remove('hidden');
    };

    window.closeVehicleEditorModal = function() {
      document.getElementById('vehicle-editor-modal')?.classList.add('hidden');
    };

    window.saveVehicleFromModal = function(e) {
      if (e && e.preventDefault) e.preventDefault();
      const id = document.getElementById('vem-id').value;
      const marca = document.getElementById('vem-marca').value.trim();
      const modelo = document.getElementById('vem-modelo').value.trim();
      const placa = document.getElementById('vem-placa').value.trim().toUpperCase();
      const chassi = document.getElementById('vem-chassi').value.trim().toUpperCase();
      const combustivel = document.getElementById('vem-combustivel').value;
      const ativo = document.getElementById('vem-ativo').value === 'true';

      if (vehicles.some(v => v.id !== id && v.placa.toUpperCase() === placa)) {
        window.showToast('Já existe outro veículo cadastrado com esta placa.', 'error');
        return;
      }

      if (id) {
        const idx = vehicles.findIndex(v => v.id === id);
        if (idx >= 0) {
          vehicles[idx] = { ...vehicles[idx], marca, modelo, placa, chassi, combustivel, ativo };
        }
        window.showToast(`Veículo ${placa} atualizado!`, 'success');
      } else {
        vehicles.push({
          id: 'v-' + Date.now(),
          marca,
          modelo,
          placa,
          chassi,
          combustivel,
          ativo
        });
        window.showToast(`Veículo ${placa} cadastrado na frota!`, 'success');
      }

      window.saveDB();
      window.closeVehicleEditorModal();
      window.renderMasterDataView();
    };

    // --- EXCLUSÃO COM PROTEÇÃO DE INTEGRIDADE ---
    window.requestDeleteRecord = function(entityType, entityId) {
      if (entityType === 'user') {
        const u = users.find(x => x.id === entityId);
        if (!u) return;
        if (u.id === currentUser.id) {
          window.showToast('Você não pode apagar o próprio usuário conectado.', 'error');
          return;
        }
        if (trips.some(t => t.beneficiaryId === u.id || t.creatorId === u.id)) {
          window.showToast('Este colaborador possui diárias vinculadas. Inative-o em vez de apagar.', 'warning');
          return;
        }
        pendingDeleteContext = { entityType, entityId };
        document.getElementById('drm-message').innerHTML = `Deseja realmente apagar o colaborador <strong>${u.nome}</strong> (CPF ${u.cpf})?`;
      } else if (entityType === 'municipality') {
        const m = municipalities.find(x => x.id === entityId);
        if (!m) return;
        if (trips.some(t => (t.destinations || []).some(d => d.munId === m.id))) {
          window.showToast('Este município está vinculado a viagens registradas. Inative-o em vez de apagar.', 'warning');
          return;
        }
        pendingDeleteContext = { entityType, entityId };
        document.getElementById('drm-message').innerHTML = `Deseja realmente apagar o município <strong>${m.nome}</strong> da tabela de diárias?`;
      } else if (entityType === 'sector') {
        const s = sectors.find(x => x.id === entityId);
        if (!s) return;
        if (users.some(u => u.setor === s.descricao)) {
          window.showToast('Existem colaboradores vinculados a este setor. Transfira-os ou inative o setor.', 'warning');
          return;
        }
        pendingDeleteContext = { entityType, entityId };
        document.getElementById('drm-message').innerHTML = `Deseja realmente apagar o setor <strong>${s.descricao}</strong>?`;
      } else if (entityType === 'vehicle') {
        const v = vehicles.find(x => x.id === entityId);
        if (!v) return;
        if (trips.some(t => t.vehicleId === v.id)) {
          window.showToast('Este veículo está vinculado a solicitações de viagem. Inative-o em vez de apagar.', 'warning');
          return;
        }
        pendingDeleteContext = { entityType, entityId };
        document.getElementById('drm-message').innerHTML = `Deseja realmente apagar o veículo <strong>${v.marca} ${v.modelo} (${v.placa})</strong>?`;
      }

      document.getElementById('delete-record-modal')?.classList.remove('hidden');
    };

    window.closeDeleteRecordModal = function() {
      pendingDeleteContext = null;
      document.getElementById('delete-record-modal')?.classList.add('hidden');
    };

    window.confirmDeleteRecord = function() {
      if (!pendingDeleteContext) return;
      const { entityType, entityId } = pendingDeleteContext;

      if (entityType === 'user') users = users.filter(x => x.id !== entityId);
      else if (entityType === 'municipality') municipalities = municipalities.filter(x => x.id !== entityId);
      else if (entityType === 'sector') sectors = sectors.filter(x => x.id !== entityId);
      else if (entityType === 'vehicle') vehicles = vehicles.filter(x => x.id !== entityId);

      window.saveDB();
      window.closeDeleteRecordModal();
      window.renderMasterDataView();
      window.showToast('Registro excluído permanentemente com sucesso.', 'success');
    };

    // =========================================================================
    // 16. CONFIGURAÇÕES DO SISTEMA (COMBUSTÍVEL, IDENTIFICADOR, RBAC, WHITE-LABEL, BACKUP)
    // =========================================================================
    window.switchSettingsTab = function(tab) {
      currentSettingsTab = tab;
      window.renderSettingsView();
    };

    window.renderSettingsView = function() {
      const canFuel = window.hasPermission('config_combustivel');
      const canSys = window.hasPermission('config_sistema');

      const tabs = [
        { id: 'fuel', label: 'Parâmetros Financeiros & Formulário', icon: 'fa-solid fa-gas-pump', visible: canFuel || canSys },
        { id: 'identifier', label: 'Identificador Único', icon: 'fa-solid fa-hashtag', visible: canSys },
        { id: 'rbac', label: 'Perfis e Permissões (RBAC)', icon: 'fa-solid fa-shield-halved', visible: canSys },
        { id: 'brand', label: 'Identidade Visual & White-Label', icon: 'fa-solid fa-palette', visible: canSys },
        { id: 'backup', label: 'Base de Testes (Backup/Reset)', icon: 'fa-solid fa-database', visible: canSys }
      ].filter(t => t.visible);

      if (!tabs.some(t => t.id === currentSettingsTab) && tabs.length) {
        currentSettingsTab = tabs[0].id;
      }

      const tabsBar = document.getElementById('settings-tabs-bar');
      if (tabsBar) {
        tabsBar.innerHTML = tabs.map(t => {
          const active = t.id === currentSettingsTab;
          return `
            <button type="button" onclick="window.switchSettingsTab('${t.id}')" class="px-4 py-2 rounded-xl text-xs font-bold transition flex items-center gap-1.5 ${
              active ? 'bg-brand text-white shadow-2xs' : 'text-slate-600 hover:bg-slate-100'
            }">
              <i class="${t.icon}"></i>
              <span>${t.label}</span>
            </button>
          `;
        }).join('');
      }

      ['fuel', 'identifier', 'rbac', 'brand', 'backup'].forEach(panelId => {
        document.getElementById(`settings-panel-${panelId}`)?.classList.toggle('hidden', panelId !== currentSettingsTab);
      });

      if (currentSettingsTab === 'fuel') {
        const uVal = document.getElementById('cfg-fuel-unit-value');
        const mQta = document.getElementById('cfg-fuel-max-quotas');
        const minJ = document.getElementById('cfg-fuel-min-quotas-just');
        const reqN = document.getElementById('cfg-fuel-require-note');
        const showV = document.getElementById('cfg-show-vehicle-section');
        if (uVal) uVal.value = Number(systemConfig.fuelQuotaDefaultValue || 0).toFixed(2);
        if (mQta) mQta.value = systemConfig.fuelMaxQuotasPerTrip || 10;
        if (minJ) minJ.value = systemConfig.combustivelMinCotasJustificativa ?? 1;
        if (reqN) reqN.checked = Boolean(systemConfig.fuelRequireJustification);
        if (showV) showV.checked = systemConfig.exibirDeslocamentoVeiculo !== false;
        window.updateFuelConfigRulePreview();
        window.renderFuelAuditHistory();
      } else if (currentSettingsTab === 'identifier') {
        const r = window.getEffectiveIdentifierRule(systemConfig.identifierRule, true);
        const pEl = document.getElementById('cfg-id-prefix');
        const nEl = document.getElementById('cfg-id-next-number');
        const dEl = document.getElementById('cfg-id-digits');
        const sEl = document.getElementById('cfg-id-suffix');
        const yEl = document.getElementById('cfg-id-reset-yearly');
        if (pEl) pEl.value = r.prefix || '';
        if (nEl) nEl.value = r.nextNumber || 1;
        if (dEl) dEl.value = String(r.digits || 4);
        if (sEl) sEl.value = r.suffix || '';
        if (yEl) yEl.checked = r.zerarSequencialPorAno !== false;
        window.updateIdentifierConfigPreview();
      } else if (currentSettingsTab === 'rbac') {
        window.renderRBACMatrix();
      } else if (currentSettingsTab === 'brand') {
        const b = systemConfig.brand;
        const sysEl = document.getElementById('wl-system-name');
        const cmpEl = document.getElementById('wl-company-name');
        const cnpjEl = document.getElementById('wl-cnpj');
        const addrEl = document.getElementById('wl-address');
        const cntEl = document.getElementById('wl-contact');
        const clrEl = document.getElementById('wl-primary-color');
        if (sysEl) sysEl.value = b.systemName || '';
        if (cmpEl) cmpEl.value = b.companyName || '';
        if (cnpjEl) cnpjEl.value = b.cnpj || '';
        if (addrEl) addrEl.value = b.address || '';
        if (cntEl) cntEl.value = b.contact || '';
        if (clrEl) clrEl.value = b.primaryColor || '#1d4ed8';
      }
    };

    window.updateFuelConfigRulePreview = function() {
      const req = Boolean(document.getElementById('cfg-fuel-require-note')?.checked);
      const minCotas = Math.max(0, Number(document.getElementById('cfg-fuel-min-quotas-just')?.value || 0));
      const preview = document.getElementById('cfg-fuel-rule-preview');
      if (!preview) return;
      if (!req || minCotas <= 0) {
        preview.textContent = 'Atualmente: A justificativa de combustível extra é opcional para qualquer quantidade de cotas.';
      } else {
        preview.textContent = `Atualmente: A justificativa será obrigatória quando o solicitante informar ${minCotas} ou mais cotas.`;
      }
    };

    window.saveFuelConfig = function(e) {
      if (e && e.preventDefault) e.preventDefault();
      const newVal = Math.max(0, Number(document.getElementById('cfg-fuel-unit-value')?.value || 0));
      const maxQ = Math.max(1, Number(document.getElementById('cfg-fuel-max-quotas')?.value || 10));
      const minCotas = Math.max(0, Number(document.getElementById('cfg-fuel-min-quotas-just')?.value || 1));
      const reqNote = Boolean(document.getElementById('cfg-fuel-require-note')?.checked);
      const showVeh = Boolean(document.getElementById('cfg-show-vehicle-section')?.checked);

      const oldVal = Number(systemConfig.fuelQuotaDefaultValue || 0);
      systemConfig.fuelQuotaDefaultValue = newVal;
      systemConfig.fuelMaxQuotasPerTrip = maxQ;
      systemConfig.combustivelMinCotasJustificativa = minCotas;
      systemConfig.fuelRequireJustification = reqNote;
      systemConfig.exibirDeslocamentoVeiculo = showVeh;

      if (oldVal !== newVal) {
        systemConfig.fuelHistory.unshift({
          date: new Date().toLocaleString('pt-BR'),
          user: currentUser.nome,
          role: window.getRoleLabel(currentUser.nivelAcesso),
          oldValue: oldVal,
          newValue: newVal,
          maxQuotas: maxQ
        });
      }

      window.saveDB();
      const fuelEl = document.getElementById('header-fuel-rate');
      if (fuelEl) fuelEl.textContent = window.formatBRL(newVal);
      window.renderFuelAuditHistory();
      window.showToast('Parâmetros financeiros e de formulário atualizados!', 'success');
    };

    window.renderFuelAuditHistory = function() {
      const tbody = document.getElementById('fuel-history-tbody');
      if (!tbody) return;
      tbody.innerHTML = (systemConfig.fuelHistory || []).map(h => `
        <tr class="hover:bg-slate-50">
          <td class="p-3 font-mono text-slate-600">${h.date}</td>
          <td class="p-3 font-bold text-slate-900">${h.user}</td>
          <td class="p-3 text-slate-600">${h.role}</td>
          <td class="p-3 text-slate-500">${window.formatBRL(h.oldValue)}</td>
          <td class="p-3 font-extrabold text-amber-800">${window.formatBRL(h.newValue)}</td>
          <td class="p-3 font-semibold text-slate-700">${h.maxQuotas} cotas</td>
        </tr>
      `).join('');
    };

    window.updateIdentifierConfigPreview = function() {
      const resetYearly = Boolean(document.getElementById('cfg-id-reset-yearly')?.checked);
      const previewRule = {
        prefix: document.getElementById('cfg-id-prefix')?.value || '',
        nextNumber: Math.max(1, Number(document.getElementById('cfg-id-next-number')?.value || 1)),
        digits: Math.max(1, Number(document.getElementById('cfg-id-digits')?.value || 4)),
        suffix: document.getElementById('cfg-id-suffix')?.value || '',
        zerarSequencialPorAno: resetYearly,
        ultimoAnoSequencial: new Date().getFullYear()
      };
      const box = document.getElementById('cfg-id-preview-box');
      if (box) box.textContent = window.formatConfiguredIdentifier(previewRule, false);

      const badge = document.getElementById('cfg-id-reset-yearly-badge');
      if (badge) {
        badge.textContent = resetYearly
          ? `Ativo • Ano Base: ${new Date().getFullYear()}`
          : 'Desativado • Contagem Contínua';
      }
    };

    window.saveIdentifierConfig = function(e) {
      if (e && e.preventDefault) e.preventDefault();
      systemConfig.identifierRule = {
        prefix: document.getElementById('cfg-id-prefix')?.value || '',
        nextNumber: Math.max(1, Number(document.getElementById('cfg-id-next-number')?.value || 1)),
        digits: Math.max(1, Number(document.getElementById('cfg-id-digits')?.value || 4)),
        suffix: document.getElementById('cfg-id-suffix')?.value || '',
        zerarSequencialPorAno: Boolean(document.getElementById('cfg-id-reset-yearly')?.checked),
        ultimoAnoSequencial: new Date().getFullYear()
      };
      window.saveDB();
      window.updateIdentifierConfigPreview();
      window.showToast('Configuração do identificador único salva!', 'success');
    };

    window.renderRBACMatrix = function() {
      const tbody = document.getElementById('rbac-matrix-tbody');
      if (!tbody) return;
      const roles = ['administrador', 'gestor', 'diretoria', 'usuario'];
      tbody.innerHTML = PERMISSION_DEFINITIONS.map(perm => `
        <tr class="hover:bg-slate-50">
          <td class="p-3.5 font-semibold text-slate-800">${perm.label}</td>
          ${roles.map(r => {
            const checked = Boolean(rolePermissions[r]?.[perm.key]);
            return `
              <td class="p-3.5 text-center">
                <input
                  type="checkbox"
                  ${checked ? 'checked' : ''}
                  onchange="window.toggleRolePermission('${r}', '${perm.key}', this.checked)"
                  class="w-4 h-4 rounded text-blue-600 cursor-pointer"
                />
              </td>
            `;
          }).join('')}
        </tr>
      `).join('');
    };

    window.toggleRolePermission = function(role, permKey, value) {
      if (!rolePermissions[role]) rolePermissions[role] = {};
      rolePermissions[role][permKey] = Boolean(value);
      window.saveDB();
      window.syncShellWithUserAndPermissions();
      window.showToast(`Permissão atualizada para o perfil ${window.getRoleLabel(role)}.`, 'info');
    };

    window.applyBrandTheme = function() {
      const b = systemConfig.brand || {};
      document.documentElement.style.setProperty('--brand-primary', b.primaryColor || '#1d4ed8');
      const authSys = document.getElementById('auth-system-name');
      const authCmp = document.getElementById('auth-company-name');
      const authCnpj = document.getElementById('auth-company-cnpj');
      const authAddr = document.getElementById('auth-company-address');
      const sbSys = document.getElementById('sidebar-system-name');
      const sbCmp = document.getElementById('sidebar-company-short');

      if (authSys) authSys.textContent = b.systemName || 'SisDiárias';
      if (authCmp) authCmp.textContent = b.companyName || '';
      if (authCnpj) authCnpj.textContent = `CNPJ: ${b.cnpj || ''}`;
      if (authAddr) authAddr.textContent = b.address || '';
      if (sbSys) sbSys.textContent = b.systemName || 'SisDiárias';
      if (sbCmp) sbCmp.textContent = b.companyName || '';

      if (b.logoDataUrl) {
        const authLogo = document.getElementById('auth-logo-container');
        const sbLogo = document.getElementById('sidebar-logo-box');
        if (authLogo) authLogo.innerHTML = `<img src="${b.logoDataUrl}" class="w-full h-full object-contain p-1" alt="Logo" />`;
        if (sbLogo) sbLogo.innerHTML = `<img src="${b.logoDataUrl}" class="w-full h-full object-contain bg-white p-1" alt="Logo" />`;
      }
    };

    window.applyPresetColor = function(hex) {
      const inp = document.getElementById('wl-primary-color');
      if (inp) inp.value = hex;
    };

    window.handleBrandLogoUpload = function(e) {
      const file = e.target?.files?.[0];
      if (!file) return;
      const reader = new FileReader();
      reader.onload = ev => {
        systemConfig.brand.logoDataUrl = ev.target?.result || '';
        window.saveDB();
        window.applyBrandTheme();
        window.showToast('Logomarca carregada!', 'success');
      };
      reader.readAsDataURL(file);
    };

    window.saveBrandSettings = function(e) {
      if (e && e.preventDefault) e.preventDefault();
      systemConfig.brand.systemName = String(document.getElementById('wl-system-name')?.value || '').trim();
      systemConfig.brand.companyName = String(document.getElementById('wl-company-name')?.value || '').trim();
      systemConfig.brand.cnpj = String(document.getElementById('wl-cnpj')?.value || '').trim();
      systemConfig.brand.address = String(document.getElementById('wl-address')?.value || '').trim();
      systemConfig.brand.contact = String(document.getElementById('wl-contact')?.value || '').trim();
      systemConfig.brand.primaryColor = document.getElementById('wl-primary-color')?.value || '#1d4ed8';
      window.saveDB();
      window.applyBrandTheme();
      window.showToast('Identidade visual White-Label salva e aplicada!', 'success');
    };

    window.exportTestDatabaseJSON = function() {
      const payload = {
        exportedAt: new Date().toISOString(),
        version: 'SisDiarias-v12.0',
        data: { systemConfig, rolePermissions, municipalities, sectors, vehicles, users, trips, adjustments }
      };
      const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = `SisDiarias_Base_Homologacao_${new Date().toISOString().slice(0, 10)}.json`;
      a.click();
      window.showToast('Backup JSON da base de testes exportado!', 'success');
    };

    window.importTestDatabaseJSON = function(e) {
      const file = e.target?.files?.[0];
      if (!file) return;
      const reader = new FileReader();
      reader.onload = ev => {
        try {
          const parsed = JSON.parse(String(ev.target?.result || ''));
          const src = parsed.data || parsed;
          if (!src || !Array.isArray(src.users)) {
            window.showToast('Arquivo JSON inválido ou incompatível.', 'error');
            return;
          }
          window.applyStateObject(src);
          window.saveDB();
          const refreshed = users.find(u => u.id === currentUser.id || u.login === currentUser.login);
          if (refreshed) currentUser = refreshed;
          window.syncShellWithUserAndPermissions();
          window.renderSettingsView();
          window.showToast('Base de homologação importada com sucesso!', 'success');
        } catch (err) {
          window.showToast('Erro ao ler arquivo JSON.', 'error');
        }
      };
      reader.readAsText(file);
      e.target.value = '';
    };

    window.openResetFactoryModal = function() {
      document.getElementById('reset-factory-modal')?.classList.remove('hidden');
    };

    window.closeResetFactoryModal = function() {
      document.getElementById('reset-factory-modal')?.classList.add('hidden');
    };

    window.confirmResetFactory = function() {
      try { window.localStorage.removeItem(STORAGE_KEY); } catch (e) {}
      const seed = window.cloneInitialSeedData();
      window.applyStateObject(seed);
      window.saveDB();
      window.closeResetFactoryModal();
      const refreshed = users.find(u => u.id === currentUser.id || u.login === currentUser.login) || users[0];
      currentUser = refreshed;
      window.syncShellWithUserAndPermissions();
      window.navigateTo(window.hasPermission('dashboard') ? 'dashboard' : 'nova-solicitacao');
      window.showToast('Base restaurada ao padrão de fábrica com sucesso!', 'success');
    };

    // =========================================================================
    // 17. INICIALIZAÇÃO SEGURA DO SISTEMA
    // =========================================================================
    (async function bootSystem() {
      try {
        await window.loadExternalSeedData();
      } catch (e) {}
      try {
        window.loadDB();
      } catch (e) {
        window.applyStateObject(window.cloneInitialSeedData());
      }
      try {
        window.applyBrandTheme();
      } catch (e) {}
    })();
