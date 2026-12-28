/** Feed links the user chose to follow inside Ember, on their way to the Feeds
 *  page in its address. */
const chosenLinks = new Set<string>();

/** The user asked to follow `link` in Ember, so the Feeds page may do so. */
export function chooseFollow(link: string): void {
  chosenLinks.add(link.trim());
}

/** Whether `link`, named in the page's address, is one the user chose. Any
 *  website can link to that address in the browser build, so one that is not
 *  only fills the Follow box. Answers yes once for each choice. */
export function takeChosenFollow(link: string): boolean {
  return chosenLinks.delete(link.trim());
}
