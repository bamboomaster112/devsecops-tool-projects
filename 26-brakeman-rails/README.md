# 26 · Brakeman: What Only a Rails-Aware Scanner Finds

> A small Rails orders app has the classic Rails mistakes: SQL built with string interpolation, `permit!`, `raw` in a view, a model attribute as a link, `send` with a request parameter, a shell command, and an end-of-life Rails. Brakeman finds them all without running the app. It also leaves out an open redirect, because it read the app's config and knows Rails 7 already blocks it. With optional checks it spots who can see whose orders, and in a pull request it fails only on what the change adds.

| | |
|---|---|
| Tool | Brakeman 8.1.1 (container) |
| Run | `./26-brakeman-rails/run.sh` |
| Builds on | Practical DevSecOps CDP 5.6 |
| Result | 9 checks |

## Did you know?

- Brakeman was created by Justin Collins in 2010. It needs no running app, no database and no installed gems: it parses the Ruby and ERB source.
- It understands Rails conventions: `params` and cookies are user input, `raw` and `html_safe` turn off escaping, `permit!` allows every attribute, `link_to` with a model attribute can carry a `javascript:` URL.
- It reads `config/application.rb`. Since Rails 7.0, `load_defaults 7.0` turns on `raise_on_open_redirects`, so `redirect_to params[:url]` raises instead of redirecting to another host, and Brakeman takes that into account.
- `brakeman --compare old.json` reports only warnings that are new or fixed since a saved report, which makes it practical to gate pull requests on an app with existing findings.

## The idea

| Step | What happens |
|---|---|
| 0 | The `shop/` app: an orders controller, two views, Rails 7.0.4 with `load_defaults 7.0` |
| 1 | Default checks: 7 warnings, exit code 3 |
| 2 | The open redirect is not reported; with `load_defaults 6.1` it is |
| 3 | `-A` adds two Unscoped Find warnings: any user can open any order |
| 4 | A pull request adds a search action; `--compare` reports exactly 1 new SQL injection |
| 5 | `shop-fixed/`: 0 warnings with every check on, exit code 0 |

## Files

- `shop/`: the vulnerable Rails app (`app/controllers/orders_controller.rb`, `app/views/orders/*.erb`, `app/models`, `config/`, `Gemfile`, `Gemfile.lock` with Rails 7.0.4).
- `shop-fixed/`: the same app written safely, on Rails 8.1.4.1, with `force_ssl` in production.
- `brakeman.Dockerfile`: `ruby:3.4-slim` with Brakeman 8.1.1, the same base as lab 20.
- `run.sh`: the six steps. The apps are copied to `out/`, so the original files never change.

## Walkthrough

### Step 0: The orders app

`OrdersController` filters orders with `Order.where("status = '#{params[:status]}'")`, finds them with `Order.find(params[:id])`, creates them with `permit!`, zips a user-named file with `system("zip ... #{params[:file]}")`, and runs a step with `@order.send(params[:step])` followed by `redirect_to params[:return_to]`. The show view prints `raw @order.note` and links to `@order.customer_url`.

### Step 1: Default checks

`brakeman -f json` reports 7 warnings and exits 3: SQL Injection, Mass Assignment (`permit!`), Command Injection, Dangerous Send, Cross-Site Scripting from `raw`, a weak-confidence Cross-Site Scripting for the `link_to` href, and Unmaintained Dependency, because support for Rails 7.0 ended on 1 April 2025. Each one depends on knowing what a Rails method does with user input.

### Step 2: It reads your config

`redirect_to params[:return_to]` is an open redirect in older Rails, but there is no warning for it. Brakeman read `load_defaults 7.0` and knows Rails 7 raises `ActionController::Redirecting::UnsafeRedirectError` for a redirect to another host. The step copies the app, lowers the defaults to 6.1, and scans again: now the Redirect warning appears. Lowering `load_defaults` is a security change, and the scan shows it.

### Step 3: Who may see which order?

With `-A`, Brakeman also runs its optional checks and adds two Unscoped Find warnings: `Order.find(params[:id])` in `show` and `run` lets any logged-in user open any order by changing the number in the URL. The Rails way is `current_user.orders.find(params[:id])`. Brakeman can only guess that orders belong to users, which is why this check is off by default. It also reports Missing Encryption, because `force_ssl` is not set in production.

### Step 4: Fail only on new warnings

The step saves a baseline report, then applies a pull request that adds a search action: `Order.where("note LIKE '%#{params[:q]}%'")`. `brakeman --compare baseline.json` reports 1 new SQL Injection and 0 fixed. The existing warnings stay in the backlog, and the pull request gate blocks only what the change adds.

### Step 5: The fixed app

`shop-fixed/` scopes every lookup to `current_user.orders`, passes the status as a hash condition, permits only `:item`, `:quantity` and `:note`, calls `system("zip", "-q", ...)` with separate arguments, runs steps from an allowlist with `public_send`, uses `simple_format` and an https-only link in the view, sets `force_ssl`, and moves to Rails 8.1.4.1. `brakeman -A` reports 0 warnings and exits 0.

## Results

- 7 warnings with default checks, 10 with all checks, 0 in the fixed app.
- The open redirect is correctly left out on Rails 7 defaults and reported on 6.1 defaults.
- A pull request with one new SQL injection is caught by `--compare` without failing on the old warnings.
- JSON reports in `out/`: default, all checks, 6.1 defaults, baseline, compare and fixed.

## How this makes you safer

- Framework-specific mistakes, such as `permit!`, unscoped finds and unsafe `link_to` hrefs, are found before review.
- Security-relevant framework defaults are part of the analysis, so weakening them is visible.
- Teams with existing warnings can still gate every pull request on new ones.
- End-of-life Rails versions are flagged like any other finding.

## Try this next

1. Run `brakeman -I` in `out/shop` to mark a warning as ignored with a note, then scan with `--ensure-ignore-notes`.
2. Add `skip_before_action :verify_authenticity_token` to `ApplicationController` and see whether Brakeman reports it.
3. Generate an HTML report with `-o report.html` and open it.

## Sources

- [Brakeman](https://brakemanscanner.org/) and its [warning types](https://brakemanscanner.org/docs/warning_types/).
- [Brakeman on GitHub](https://github.com/presidentbeef/brakeman).
- [Rails 7.0 release notes](https://guides.rubyonrails.org/7_0_release_notes.html) (`raise_on_open_redirects`) and [Rails maintenance policy](https://rubyonrails.org/maintenance).
