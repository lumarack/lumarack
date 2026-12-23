// The team window's server name, for what has to say it away from the top
// bar (a dialog covers it).
let name = $state('');

export const setTeamName = (v: string) => (name = v);
export const teamName = () => name;
