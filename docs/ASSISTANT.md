# The assistant

The assistant writes commands, macros and runbooks for you, and explains text from a terminal. It only writes text: it cannot reach your hosts, and nothing it proposes runs until you run it.

It is off until an admin sets it up.

## Set it up (instance admin)

Open **Settings** and go to **Assistant**, or click **Assistant** above the terminals and follow the hint.

| Provider | What you need |
| --- | --- |
| Claude API | An API key from the [Claude Console](https://platform.claude.com/) |
| Gemini | An API key from [Google AI Studio](https://aistudio.google.com/) |
| OpenAI-compatible | The address and model of the service, and its key if it needs one |
| A model on your own computer or network | Its address, for example `http://127.0.0.1:11434/v1` for Ollama, with the provider **OpenAI-compatible** |

Choose **Add provider**, give it a name, enter the model, turn it on and save. You can add several, each with its own key, model and daily limit, and turn each on or off. One of them is the **default**: it is chosen first when somebody asks.

- A Claude, Gemini or ChatGPT **subscription does not work here**. It covers the provider's own apps; an API key is billed separately, by use.
- The key is stored encrypted in the vault and never shown again. Changing the provider or address drops it, so that a key never goes to another service.
- **Requests per day** limits what everyone on this server can use of that provider together. Each user can also send at most 30 requests an hour.
- The providers hold for the whole server. In the desktop app it holds for this computer only; a team server has its own.

With a model on your own network, nothing leaves that network. With any other provider, read its terms on how long it keeps requests before you turn this on.

## Ask for something

Everyone who may connect to a host sees **Assistant** above the terminals. It is also in the command palette as **Ask the assistant…**.

1. Choose the AI provider, if there are several, and what you want: a command, a macro, a runbook, or an explanation.
2. Write the question. The hosts of the open tab are filled in; remove those that do not matter.
3. Choose **Show what will be sent**. You see the exact message, the provider, the address and the model.
4. Read it, then choose **Send to …**. The button names the provider.

Lumarack never changes to another provider by itself. If one does not answer, you choose the next.

To have terminal output explained, select it in the terminal and click the assistant button of that pane.

Good questions name the goal and the limits: "Show the ten largest folders under /var, without crossing file systems" works better than "disk full".

## Use the answer

- **A command** can be copied or taken over into *Run command*, where you choose the hosts and start it yourself.
- **A macro** opens in the macro editor, **a runbook** in the runbook editor. Read every line before you save.

The answer can be wrong. Check commands that change or delete something, and try them on a lab host first.

## What is sent, and what is not

Sent: your question, the name, environment and operating system of the hosts you left in the list, and the text in **Selected text**.

Never sent: passwords and keys from the vault, addresses of hosts, and terminal output that you did not select.

Text that looks like a password, token or key is blanked out first. This can miss some, which is why you see the message before it goes. Output from a host can also contain text meant to mislead the assistant, one more reason to read its answer before you use it.

Lumarack does not store questions or answers. The audit log records who asked, when and for which hosts.

## If it does not work

| What you see | What to do |
| --- | --- |
| No **Assistant** button | It is off, or you may not connect to any host here. Ask an admin. |
| "Check the model name and the API key." | The provider refused the request. Compare both with the provider's console. |
| The daily limit is reached | Wait, or have an admin raise **Requests per day**. |
| A local model does not answer | Check that it runs and that the Lumarack server, not only your browser, can reach its address. |
