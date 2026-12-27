# pyetrade (Python E-Trade API Wrapper)

[![PyPI](https://img.shields.io/pypi/v/pyetrade.svg)](https://pypi.python.org/pypi/pyetrade)
[![PyPI](https://img.shields.io/pypi/l/pyetrade.svg)]()
[![PyPI](https://img.shields.io/pypi/pyversions/pyetrade.svg)](https://pypi.python.org/pypi/pyetrade)
[![Build Status](https://github.com/jessecooper/pyetrade/actions/workflows/build.yml/badge.svg?branch=master)](https://github.com/jessecooper/pyetrade/actions/workflows/build.yml/badge.svg?branch=master)
[![codecov](https://codecov.io/gh/jessecooper/pyetrade/branch/master/graph/badge.svg)](https://codecov.io/gh/jessecooper/pyetrade)

## Completed

* Authorization API (OAuth)
  * get_request_token
  * get_access_token
  * get_access_token_from_callback (callback URL with `oauth_verifier`)
  * ETradeCallbackServer (captures the callback redirect locally)
  * ETradeHeadlessOAuth.authorize (headless or interactive browser login)
  * renew_access_token
  * revoke_access_token


* Alerts API
  * list_alerts
  * list_alert_details
  * delete_alert


* Accounts API
  * list_accounts
  * get_account_balance
  * get_account_portfolio
  * get_portfolio_position_lot
  * list_transactions
  * list_transaction_details


* Order API
  * list_orders
  * list_order_details
  * find_option_orders
  * preview_equity_order
  * change_preview_equity_order
  * place_equity_order
  * place_changed_equity_order
  * place_option_order
  * place_changed_option_order
  * cancel_order


* Market API
  * look_up_product
  * get_quote
  * get_option_chains
  * get_option_expire_date

## Install

```bash
pip install pyetrade
```
OR
```bash
git clone https://github.com/jessecooper/pyetrade.git
cd pyetrade
sudo make init
sudo make install
```

## Example Usage

To create the OAuth tokens:

```python
import pyetrade

consumer_key = "<CONSUMER_KEY>"
consumer_secret = "<SECRET_KEY>"

oauth = pyetrade.ETradeOAuth(consumer_key, consumer_secret)
print(oauth.get_request_token())  # Use the printed URL

verifier_code = input("Enter verification code: ")
tokens = oauth.get_access_token(verifier_code)

print(tokens)
```

### Browser-assisted authorization

Install the optional browser dependencies in this checkout.

```bash
pip install ".[headless]"
playwright install chromium firefox
```

To sign in and complete MFA yourself, omit the web credentials and use a
visible browser. After sign-in, pyetrade **approves access automatically**,
reads the displayed verification code and exchanges it using the original
request token. Leave the approval screen open for pyetrade.

```python
import pyetrade

oauth = pyetrade.ETradeHeadlessOAuth(
    consumer_key, consumer_secret, headless=False, timeout=300
)
tokens = oauth.authorize()
```

For headless login, supply your web credentials and any required second
factor. This example prompts locally for the six-digit security code on
the login form. A callable can also supply a fresh code for unattended use.

```python
import os
from getpass import getpass
import pyetrade

oauth = pyetrade.ETradeHeadlessOAuth(
    consumer_key,
    consumer_secret,
    username=os.environ["ETRADE_USERNAME"],
    password=os.environ["ETRADE_PASSWORD"],
    browser="firefox",
    security_code=lambda: getpass("E*TRADE login security code: "),
)
tokens = oauth.authorize()
```

Omit `security_code` if your login form does not require it. A separate
challenge after login uses `otp_callback`. Both examples default to
`callback_url="oob"`. If E*TRADE removes a registered callback, pyetrade
can also read the code displayed after approval with the old URL configured.

If E*TRADE has a callback URL registered for your consumer key, you can also
skip the copy/paste with a regular browser: run `pyetrade.ETradeCallbackServer`
locally, pass `server.url` as `callback_url`, open the request-token URL and call
`server.wait_for_verifier()`. See the
[documentation](https://pyetrade.readthedocs.io/en/latest/examples.html) for details.

And then on the example code:

```python
import pyetrade

consumer_key = "<CONSUMER_KEY>"
consumer_secret = "<SECRET_KEY>"
tokens = {'oauth_token': '<TOKEN FROM THE SCRIPT ABOVE>',
          'oauth_token_secret': '<TOKEN FROM THE SCRIPT ABOVE>'}

accounts = pyetrade.ETradeAccounts(
    consumer_key,
    consumer_secret,
    tokens['oauth_token'],
    tokens['oauth_token_secret']
)

print(accounts.list_accounts())
```

## Documentation

[PyEtrade Documentation](https://pyetrade.readthedocs.io/en/latest/)

## Contribute to pyetrade

[ETrade API Docs](https://apisb.etrade.com/docs/api/account/api-account-v1.html)

### Development Setup:

* Fork pyetrade
* Setup development environment

```bash
make init
make devel
```
OR
```bash
pip install -r requirements.txt
pip install -r requirements_dev.txt
pip install -e .
pre-commit install --hook-type pre-commit --hook-type pre-push --install-hooks -t post-checkout -t post-merge
```

* Lint (Run analysis - pre-commit-config)

```bash
make analysis
```

* Test (Coverage >= 90%)

```bash
make test
```

* Push Changes
  * Push changes to a branch on your forked repo


* Create pull request
  * Open a pull request on pyetrade and put your fork as the source of your changes
