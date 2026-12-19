# План: от $0 до первых оплат за 14 дней

**Продукт:** бесплатный аудит злоупотребления бесплатным тарифом (free-tier) для ИИ-приложений. Аудит — это лид-магнит. Продаём пилот live-API для проверки регистраций: $49/мес навсегда для первых 10 команд.

**Цель на 14 дней:** 20 проведённых аудитов → 5 предоплат за пилот.

---

## 1. Запуск с iPhone (день 1, $0)

1. Открыть репозиторий в Safari → **Settings → Pages**.
2. Source: **Deploy from a branch** → Branch: `main`, папка `/ (root)` → **Save**.
3. Через 1–2 минуты сайт будет на `https://<логин>.github.io/<репо>/`.
4. formspree.io → **New form** → скопировать адрес вида `https://formspree.io/f/xxxxxxx`.
5. В GitHub открыть `assets/config.js` → значок карандаша:
   - `formspreeEndpoint`: вместо `YOUR_FORMSPREE_ENDPOINT` вставить адрес формы;
   - `telegramUrl`: вместо `https://t.me` вставить свою ссылку `https://t.me/логин`;
   - **Commit**.

Пока адрес формы не вставлен, форма предлагает написать в Telegram.

## 2. Кому продаём

Подходят продукты, у которых есть:
- бесплатные кредиты или генерации при регистрации;
- дорогой запрос: картинки, видео, голос, музыка, длинные LLM-цепочки;
- команда 1–20 человек и основатель, который сам пишет в X или LinkedIn.

**Где искать (100 штук за день 2):**
- Product Hunt, категория AI, запуски за последние 90 дней.
- Каталоги ИИ-инструментов, фильтр «Free trial» или «Freemium».
- Поиск в X: `"free credits" "multiple accounts"`, `"free tier" abuse`, `"temp mail" signups`.
- Reddit r/SaaS, r/indiehackers, Indie Hackers: посты с жалобами на абьюз бесплатного тарифа.

Таблица контактов: продукт | основатель | X/email | бесплатных кредитов | статус.

## 3. Ежедневная работа (дни 2–14)

| Дни | Действие | Норма |
|---|---|---|
| 2 | Собрать список из 100 продуктов | 100 строк |
| 3 | Публичный пост в X, Indie Hackers, r/SaaS | 3 поста |
| 3–9 | Персональные DM или email | 15–20 в день |
| 5–12 | Разборы аудитов: созвон 15 мин или переписка | 2–3 в день |
| 8–14 | Оффер пилота с предоплатой | каждому после аудита |

Данные основатель прогоняет сам у себя в браузере. Тебе он присылает только текст кнопки **Copy summary**. Персональные данные к тебе не попадают.

## 4. Тексты (английский, глобальный рынок)

**Пост:**
> AI apps have a problem SaaS never had: every free user costs real money.
> Gmail dot-aliases, temp inboxes, cloud IPs and headless browsers turn a 50-credit free tier into a farm.
> I built a free audit: drop your signups CSV, get a scored report of multi-accounts and what they cost you. Runs entirely in your browser, nothing is uploaded.
> {ссылка}
> (screenshot: synthetic demo data)

**DM:**
> Hi {name}, {product} gives {N} free credits at signup, which is exactly what account farms go after (gmail dot tricks, temp inboxes, cloud IPs).
> I made a free in-browser audit, no upload: {link}
> Export the last 30 days of signups (email, created_at, ip, credits used) and it shows how much free usage goes to multi-accounts. Curious what you'd find.

**Email** (тема: `{product} free credits: quick abuse check`). Текст как у DM, плюс: *Happy to walk through the results in 15 minutes.*

**Ответ в треде с жалобой** (сначала польза, потом ссылка):
> Three cheap fixes: normalize gmail dots and +tags before checking duplicates, block a disposable-domain list, rate-limit signups per /24. If you want to measure how bad it is first, I built a free in-browser audit: {link}

**Оффер пилота после аудита:**
> Your audit: {X}% of signups flagged, about ${Y} of free usage in 30 days.
> Pilot: one API call at signup returns a risk score and a suggested action. 14 days in shadow mode first (nothing blocked), with a weekly report of what would have been caught.
> Founding price $49/mo, locked for life, for the first 10 teams. Month 1 prepaid, starts {date}. If shadow mode doesn't find abuse worth more than the price, full refund.

## 5. Критерии решения на день 14

| Результат | Решение |
|---|---|
| ≥20 аудитов и ≥5 предоплат | Claude строит API, старт пилотов |
| 10–20 аудитов, 1–4 оплаты | Менять сегмент (видео/голос) или цену |
| <10 аудитов на 100 контактов | Боль слабая → переход к другой идее |

## 6. Бюджет $100

| Статья | Сумма | Когда |
|---|---|---|
| GitHub Pages, Tally, Cal.com | $0 | сразу |
| Домен .com | ~$10–15 | после первых ответов |
| Хостинг API (Railway) | ~$5/мес | после первых предоплат |
| Резерв | ~$80 | не тратить до оплат |

## 7. Риски, закрыть до первых продаж

- **Приём платежей.** Stripe работает не во всех странах. Проверь свою страну. Альтернативы — Lemon Squeezy или Paddle: они сами продавцы и платят тебе выплатами. Список стран для выплат тоже нужно проверить.
- **Технические вопросы.** Клиенты — разработчики, они спросят, как работает скоринг. Таблица сигналов в README отвечает на 90% вопросов. Выучи её.
- **Ложные срабатывания.** Общий IP бывает у офиса или мобильного оператора. Пилот всегда начинается без блокировок (shadow mode).
- **Чужие результаты.** Никогда не публикуй результаты чужого аудита без письменного согласия.
