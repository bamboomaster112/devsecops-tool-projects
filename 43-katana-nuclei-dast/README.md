# 43 · Katana and Nuclei: Crawl First, Then Fuzz

> A small shop links to a few pages, and its JavaScript calls two API endpoints that no page links to. A plain crawl finds no API at all. Katana with JavaScript parsing finds the order lookup, and Nuclei's DAST mode fuzzes its parameter and finds a SQL injection. The search endpoint, built from a variable in the JavaScript, stays hidden until it is added from the API's route list; then the reflected XSS in it shows up too. On the fixed shop, the same run finds nothing.

| | |
|---|---|
| Tools | Katana 1.9.0, Nuclei 3.11.1 (DAST mode) |
| Run | `./43-katana-nuclei-dast/run.sh` |
| Builds on | Practical DevSecOps CDP 6.19 to 6.21 |
| Result | 8 checks |

## Did you know?

- Katana and Nuclei are both by ProjectDiscovery. Katana's output is a list of URLs, which Nuclei reads with `-l`.
- `katana -jc` parses JavaScript files for paths. It cannot resolve a URL that the code builds from variables; `katana -headless` runs a browser and sees the requests the page really makes.
- `nuclei -dast` runs fuzzing templates. Each one takes a request that was found and changes one part of it, such as one query parameter at a time.
- A scanner can only test what it has found. Feeding it the API's own route list or OpenAPI file closes the gap a crawl leaves.

## The idea

| Step | What happens |
|---|---|
| 0 | The shop: `/`, `/about`, `/products?page=N`, and `/static/app.js`, which calls `/api/v2/orders?id=` and `/api/v2/search?q=` |
| 1 | A link crawl: 7 URLs, none under `/api` |
| 2 | A crawl with `-jc`: `/api/v2/orders?id=` is found; `/api/v2/search` is not |
| 3 | Nuclei DAST on the crawl: SQL injection in the order lookup, proved with a UNION query |
| 4 | The search URL is added from the route list: the reflected XSS is found as well |
| 5 | The fixed shop: 0 findings |

## Files

- `app.py`: the shop. `VARIANT=vulnerable` reflects the search term unescaped and builds the order query with an f-string; `VARIANT=fixed` uses `html.escape` and a bound parameter.
- `templates/sqli-error.yaml`: a fuzzing template that adds `'` to each query parameter and looks for a database error.
- `templates/reflected-xss.yaml`: a fuzzing template that replaces each query parameter with `"><kbx-xss-43>` and looks for it, unescaped, in an HTML response.
- `run.sh`: starts the shop on the lab network `kbx-lab43`, runs the crawls and the fuzzing, and writes the URL lists and JSONL results to `out/`. Katana and Nuclei are installed by `setup/install-series2.sh`.

## Walkthrough

### Step 1 and 2: Two crawls

A link crawl (`katana -d 3`) follows the HTML links and finds 7 URLs: the home page, about, four product pages and the JavaScript file. With `-jc`, Katana also reads `app.js` and finds `/api/v2/orders?id=`, which appears there as a string. It does not find `/api/v2/search`, because the code builds it as `api + '/search?q='`.

### Step 3: Fuzz what the crawl found

`nuclei -dast -t templates/ -l links-and-js.txt` sends each fuzzing template to each URL with a query parameter. The SQL template adds a quote to `id`, gets `sqlite3.OperationalError` back, and reports the injection. The products page takes an integer, so nothing happens there. The proof:

`/api/v2/orders?id=0 UNION SELECT 0, group_concat(customer), sum(total) FROM orders` returns every customer and the sum of all orders.

### Step 4: Add what the crawl missed

`/api/v2/search?q=shoes`, from the API's route list, is added to the URL list. The XSS template's marker comes back unescaped in an HTML response, and the reflected XSS is reported.

### Step 5: The fixed shop

The search escapes its output and the order lookup binds `id` as a parameter. The same URL list and the same templates give 0 findings.

## Results

- Link crawl: 0 API endpoints. JavaScript crawl: 1 of 2.
- Fuzzing the crawl: 1 finding (SQL injection). Fuzzing the crawl plus the route list: 2 findings.
- Fixed shop: 0 findings.

## How this makes you safer

- Endpoints that only the frontend knows about get tested, not just the pages people click on.
- The gap between what a crawler finds and what the API really has becomes visible, and the route list fills it.
- Small fuzzing templates turn a class of bug into a repeatable check for every endpoint found.

## Try this next

1. Run `katana -jsl` (jsluice) and compare the URLs it extracts from `app.js`.
2. Write a third fuzzing template with `part: header` that injects into `User-Agent`, and run it on the same list.
3. Change the fuzzing `mode` from `single` to `multiple` and look at the requests Nuclei sends (`-debug-req`).
4. On a machine with Chrome, run `katana -headless -xhr` and see whether it finds `/api/v2/search`.
