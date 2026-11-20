# Inspected errors

Held-out split, threshold 0.5. 12 false negatives, 5 false positives.

## False negatives — phishing delivered to the inbox

- **`or3i1eqvcidtpwmp-d2f3qnj8qolbs2nt-2260d-388b5@septifix.best`** (score 0.195)
  - subject: `Sorry we missed you! Schedule your next delivery date.`
  - patterns fired: delivery_pretext
  - words: 400
  - excerpt: Sorry we missed you! Schedule your next delivery date. Sorry we missed you! Schedule your next delivery date. http://septifix.best/iWt7aYxHPIPNQGaeVN3iu_u7FowPyYPpWyQqdiwRKiEgggXi5Q http://septifix.best/NngWm08dPUv3g5yec

- **`4uoofykr7aus.HPeLQ3AFoM8b2bc6rmt11Q2@tracking.unicornexpmail.shop`** (score 0.285)
  - subject: `Request for Reimbursement`
  - patterns fired: none
  - words: 96
  - excerpt: Request for Reimbursement Dear Sir/Ma’am, I, Stefan Heidrich, write this letter to you to request a refund. I got a positive review from a colleague of mine and that was the reason why I patronized you but I was not sati

- **`rjrvro88k7tiizl6-zzkla815wp35zxjr-2260d-388b5@medicinalgardenkit.za.com`** (score 0.330)
  - subject: `Extend your account for free`
  - patterns fired: urgency_deadline_pressure
  - words: 442
  - excerpt: Extend your account for free Extend your account for free http://medicinalgardenkit.za.com/SDeT6EMGH-IwKsUFAeOWbjrEI-cebUkPoIOPBrLNg-abcc8 http://medicinalgardenkit.za.com/P7h2aH3tN8CkPbhOi5kFbYbTjsyTSuv7J6ajApcHFv1eVZo 

- **`20240128034443427777@wvbflyh.cn`** (score 0.415)
  - subject: `【三井住友】SMBCカードアカウントの再認証が必要です`
  - patterns fired: none
  - words: 26
  - excerpt: 【三井住友】SMBCカードアカウントの再認証が必要です いつも 三井住友銀行 をご利用いただきありがとうございます。 お客さまのWEBサイトのご利用につきまして、パスワード等の入力相違が続きましたので、 本日より当社サイトのご利用（WEB、スマートフォン 共通）を一時制限させていただきました。 お客さまにはお手数をおかけいたしますが、本人確認後、制限を解除することができますので、 何卒ご理解とご協力をお願い申しあげます。 本人確認をご希

- **`20240911201211.8DA7F821EA4A90CC@medwayus.net`** (score 0.432)
  - subject: `Re: 25G Extra Storage Limit`
  - patterns fired: none
  - words: 73
  - excerpt: Re: 25G Extra Storage Limit Attn: jose@monkey.org Hi, This is the IT Manager for monkey.org I have been instructed to increase the storage capacity on your email address to 25G Extra Storage Limit. All you need to do is 

- **`26372024015301B4A2F85FCD-4146ECB9E1@iguyfydraerstdfygufdtrserdtfhjhgfcfng.com`** (score 0.449)
  - subject: `您的 Monkey 激活码`
  - patterns fired: none
  - words: 24
  - excerpt: 您的 Monkey 激活码 Monkey 激活码。 由於近期維護及系統升級, monkey.org 暫時限制了與 IMAP 伺服器的同步嘗試。若要繼續同步此帳戶，請使用下面提供的代碼手動啟動您的帳戶。 启用设置 ： am9zZUBtb25rZXkub3Jn 启动你的账号 https://pixel.everesttech.net/84/c?ev_sid=90&ev_lx=10039669684&ev_crx=4331111444&ev_

## False positives — legitimate mail withheld

- **`7910726.0.27May2002215326@mp.opensrs.net`** (score 0.786)
  - subject: `Automated 30 day renewal reminder 2002-05-27`
  - patterns fired: urgency_deadline_pressure
  - words: 52
  - excerpt: Automated 30 day renewal reminder 2002-05-27 The following domains that are registered as belonging to you are due to expire within the next 60 days. If you would like to renew them, please contact nic@starflung.com; oth

- **`E17wX3l-0004o7-00@usw-sf-list2.sourceforge.net`** (score 0.625)
  - subject: `(SPAM? 08.00) example.sourceforge.net mailing list memberships reminder`
  - patterns fired: urgency_deadline_pressure, delivery_pretext
  - words: 865
  - excerpt: (SPAM? 08.00) example.sourceforge.net mailing list memberships reminder ******************************************************************************* This is an official mailing from SourceForge.net. You are receiving 

- **`OneIncomeLiving-1412@groups.msn.com`** (score 0.581)
  - subject: `Re: Hi! I'm new here.`
  - patterns fired: urgency_deadline_pressure
  - words: 209
  - excerpt: Re: Hi! I'm new here. New Message on One Income Living Hi! I'm new here. Reply Reply to Sender Recommend Message 11 in Discussion From: joyful Thank you for all the advice. Currently I'm trying to saving enough for emerg

- **`OneIncomeLiving-1405@groups.msn.com`** (score 0.552)
  - subject: `Re: Hi! I'm new here.`
  - patterns fired: urgency_deadline_pressure
  - words: 226
  - excerpt: Re: Hi! I'm new here. New Message on One Income Living Hi! I'm new here. Reply Reply to Sender Recommend Message 6 in Discussion From: joyful Thank you! I'll be very careful as to choose where to invest. I invest in coll

- **`D0A7D6543169D3119B3E00902789397E044219E7@oasis006.msc.ie`** (score 0.505)
  - subject: `[ILUG] Quake 3`
  - patterns fired: urgency_deadline_pressure
  - words: 208
  - excerpt: [ILUG] Quake 3 Hi, I've installed Quake 3 onto my computer and it starts to run up ok but as soon as the graphics start it bails out. It complains that there is an error in sis_drv.o, the line before this says that it is
