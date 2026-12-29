import * as m from '$lib/paraglide/messages';

/**
 * What a file rating of 1 to 5 says, or '' for none. The scale is eMule's, as
 * every client on the network reads it, and there 1 does not mean "bad": it
 * marks the file as a fake.
 */
export function ratingName(rating: number): string {
  switch (rating) {
    case 1: return m.rating_name_1();
    case 2: return m.rating_name_2();
    case 3: return m.rating_name_3();
    case 4: return m.rating_name_4();
    case 5: return m.rating_name_5();
    default: return '';
  }
}
