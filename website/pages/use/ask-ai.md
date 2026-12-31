---
title: Ask an AI
summary: For a message without an explanation, or to ask what matters most.
---
DaemonSight explains problems from the documentation of the program they come from. When it has no explanation for one, or you want to know more, you can ask an AI. This is off until you set it up.

## Choose who answers

| | What you need | Where your question goes |
|---|---|---|
| Claude, OpenAI or Gemini | An API key | To that company |
| Ollama | A computer with a graphics card | Nowhere. It stays on your network |

An API key is billed by use, apart from a chat subscription. Some subscriptions include credit for it: [Claude Max, Ultra and Team](https://platform.claude.com/docs/en/about-claude/api-credits-for-subscribers), and [ChatGPT Pro and Business](https://developers.openai.com/api/docs/guides/chatgpt-api-credits). You can't sign in with the subscription itself.

For Gemini, use a key from a project with billing turned on. On the free tier, [Google may use what you send, and people may read it](https://aistudio.google.com/docs/terms).

## Set it up

1. Open **Settings** and choose the **AI** tab.
2. Choose the **Provider**. Its settings appear below.
3. Paste your API key. For Ollama, enter its address instead.
4. Choose **Test**, or **Test Ollama**. It says whether the key or the server works, without asking a question.
5. Save.

![The AI settings with Ollama chosen: its address, the model, and the button that tests both.](/ask-settings.png)

Set a spending limit on the provider's site too. DaemonSight sends 20 questions in 24 hours at most, unless you change that.

## Ask

Choose **Ask AI** below a problem on the Logs page, or beside a finding. The page shows the documented steps first. Below them is the exact text that would be sent.

Names, addresses and accounts are taken out: `photos.example.com` becomes `SITE_1`. The hub puts the real ones back into the answer. Read the text before you send it, because DaemonSight can't know everything that is private to you. The name of a container image stays, for example, also when your own account is in it. You can change it, or add what you have tried.

![A question before it is sent. The site is called SITE_1 and the addresses LOCAL_ADDRESS_1 and 2.](/ask-question.png)

Nothing leaves the hub until you choose **Send**.

## Ask about everything at once

The **Ask AI** button in the corner of every page opens a chat about all your systems. Choose a question such as **What should I worry about most?**, or type your own.

![The chat: a question, an answer with links to the findings it is about, and room to ask more.](/chat.png)

The AI gets a summary that the hub writes: your systems, the open findings in order of importance, the errors your logs repeat, and what changed this week. It doesn't get your logs, and it can't look anything up. You see the summary before the first question is sent. Further questions in the same chat go out as soon as you choose **Send**.

Below each point is a link to the finding or log problem it is about, so you can check it. **Start over** deletes the chat.

## Use the answer with care

An AI can be wrong and sound certain. The answer is marked **Not checked**, says what it isn't sure of, and names documentation to compare it with. Look up a command before you run it, above all one that deletes or changes something.

![An answer marked Not checked, with what it means, what to do, what the AI isn't sure of, and documentation to check.](/ask-answer.png)

An answer is only text. It can't change anything on your systems, and it never becomes a finding or an alert.

## Run your own with Ollama

The computer needs [Ollama](https://ollama.com/download) 0.31.2 or newer. Choose a model by the memory of its graphics card:

| Graphics memory | Model | Download |
|---|---|---|
| 8 GB | `qwen3.5:9b` | 6.6 GB |
| 12 to 16 GB | `gemma4:12b` | 8.0 GB |
| 24 GB | `qwen3.8:27b` | 17.7 GB |

Without a graphics card, use one of the companies instead. On a server processor from 2012, a small model took over a minute and a half for an answer, and named files that don't exist.

1. Download the model, for example with `ollama pull qwen3.5:9b`.
2. Let Ollama listen on your network: set `OLLAMA_HOST=0.0.0.0` for it, and restart it. Ollama has no sign-in, so never open its port to the internet.
3. In DaemonSight, enter its address, such as `http://192.0.2.20:11434`.

After a question, `ollama ps` shows whether the model fits: under **PROCESSOR** it should say 100% GPU. If it doesn't, lower **Context**, or close what else uses the card.

- **Thinking** makes answers better and slower. Leave it on, unless it takes too long.
- **Context** is how much the model can hold at once. Below 16,384, a long answer can be cut off.
- **Send names and addresses** gives Ollama the text with nothing taken out except passwords and tokens.
