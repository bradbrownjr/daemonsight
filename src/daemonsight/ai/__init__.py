"""Asking an AI about a log problem or a finding: only when somebody presses the button, and only after the documented guidance.

  keys.py       the API keys, one file for each provider
  private.py    takes names, addresses and secrets out of a question, and puts them back into the answer
  providers.py  one question to Claude, OpenAI, Gemini or Ollama, and the test of a key or server
  ask.py        what is asked, the daily limit, and the stored answers

An answer is text on a page. Nothing here runs a command, changes a system, or gives the AI a way to ask for either."""
