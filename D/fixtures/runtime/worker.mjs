export function fixtureReply(messages) {
  const prompt = messages.map(message => message.role + ': ' + message.content + '\n').join('');
  return { text: 'fixture reply', input: Buffer.byteLength(prompt) };
}
