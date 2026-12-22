.navbar {
            display: flex; justify-content: space-between; align-items: center;
            background: var(--bg-card); border: 1px solid var(--border);
            padding: 18px 24px; border-radius: 14px; margin-bottom: 24px;
            flex-wrap: wrap; gap: 15px;
        }
        .brand { display: flex; align-items: center; gap: 12px; }
        .brand-logo {
            width: 40px; height: 40px; background: linear-gradient(135deg, #3b82f6, #06b6d4);
            border-radius: 10px; display: flex; align-items: center; justify-content: center;
            font-size: 20px; box-shadow: 0 4px 15px rgba(59, 130, 246, 0.35);
        }
        .brand h1 { font-size: 20px; font-weight: 700; letter-spacing: -0.3px; }
        .brand span { font-size: 13px; color: var(--text-muted); display: block; }
        
        .nav-actions { display: flex; gap: 12px; align-items: center; }
        .btn {
            padding: 10px 18px; border-radius: 8px; font-weight: 600; font-size: 14px;
            cursor: pointer; border: none; transition: all 0.2s; display: inline-flex; align-items: center; gap: 8px;
        }
        .btn-primary { background: var(--accent); color: #fff; box-shadow: 0 4px 12px rgba(59, 130, 246, 0.3); }
        .btn-primary:hover { background: var(--accent-hover); transform: translateY(-1px); }
        .btn-primary:disabled { background: #334155; cursor: not-allowed; box-shadow: none; transform: none; }
        .btn-outline { background: transparent; border: 1px solid var(--border); color: var(--text-main); }
        .btn-outline:hover { background: var(--bg-hover); }

        .progress-wrapper {
            background: var(--bg-card); border: 1px solid var(--border);
            border-radius: 10px; padding: 14px 20px; margin-bottom: 24px; display: none;
        }
        .progress-info { display: flex; justify-content: space-between; font-size: 13px; margin-bottom: 8px; color: var(--text-muted); }
        .progress-track { height: 8px; background: #1e293b; border-radius: 99px; overflow: hidden; }
        .progress-fill { height: 100%; width: 0%; background: linear-gradient(90deg, #3b82f6, #10b981); transition: width 0.2s ease; }

        .kpi-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); gap: 18px; margin-bottom: 24px; }
