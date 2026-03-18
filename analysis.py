from itertools import product
import numpy as np


def build_sbox_ddt(heys):
    """
    Build the Differential Distribution Table (DDT) for the cipher S-box.

    This function computes the differential distribution table for the 4-bit
    substitution box used in the Heys cipher. For each input difference alpha
    and each possible input value x, it evaluates the corresponding output
    difference beta and counts how often the transition alpha -> beta occurs.
    After counting all transitions, the table is normalized to obtain
    differential probabilities.

    Parameters:
        heys: An instance of the Heys cipher that provides access to the S-box
              through the substitution operation.

    Returns:
        A 16x16 NumPy array in which rows correspond to input differences,
        columns correspond to output differences, and each entry contains
        the probability of the corresponding S-box differential transition.
    """
    diff_table = np.zeros((16, 16))

    for alpha in range(16):
        for x in range(16):
            y1 = heys.substitution(x ^ alpha)
            y2 = heys.substitution(x)
            beta = y1 ^ y2

            diff_table[alpha][beta] += 1

    diff_table /= 16

    return diff_table


def build_round_differences(alpha, diff_s_block_table):
    """
    Build all possible 16-bit output differences after the substitution layer
    for a given 16-bit input difference.

    This function decomposes the input difference into four 4-bit nibbles
    and, for each nibble, determines all possible output differences with
    non-zero differential probability according to the S-box differential
    distribution table. It then combines these nibble-wise transitions into
    full 16-bit output differences and computes their probabilities as the
    product of the corresponding S-box differential probabilities.

    Parameters:
        alpha: A 16-bit input difference applied to the substitution layer.
        diff_s_block_table: A 16x16 differential distribution table for one
                            4-bit S-box, where each entry contains the
                            probability of the corresponding differential transition.

    Returns:
        A dictionary in which each key is a 16-bit output difference after
        the substitution layer, and each value is the probability of the
        transition from alpha to that output difference.
    """
    alpha_nibbles = []
    for nibble_index in range(4):
        nibble = (alpha >> (4 * nibble_index)) & 0xF
        alpha_nibbles.append(nibble)

    possible_beta_nibbles = []
    for nibble_index in range(4):
        current_alpha = alpha_nibbles[nibble_index]

        current_possible_betas = []
        for beta in range(16):
            if diff_s_block_table[current_alpha][beta] != 0:
                current_possible_betas.append(beta)

        possible_beta_nibbles.append(current_possible_betas)

    round_differences = {}

    for beta_combination in product(*possible_beta_nibbles):
        beta = 0
        probability = 1

        for nibble_index in range(4):
            current_beta = beta_combination[nibble_index]
            current_alpha = alpha_nibbles[nibble_index]

            beta |= current_beta << (4 * nibble_index)
            probability *= diff_s_block_table[current_alpha][current_beta]

        round_differences[beta] = probability

    return round_differences


def build_input_differences():
    """
    Build all 16-bit input differences with exactly one active non-zero nibble.

    This function generates the set of input differences used as starting
    points for the search of high-probability differentials. Each generated
    difference has exactly one non-zero 4-bit nibble and three zero nibbles,
    which corresponds to activating only one S-box position at the input.

    Parameters:
        This function does not take any parameters.

    Returns:
        A list of 16-bit input differences in which exactly one nibble is
        non-zero and its value ranges from 1 to 15.
    """
    input_differences = []

    for nibble_index in range(4):
        for value in range(1, 16):
            alpha = value << (4 * nibble_index)
            input_differences.append(alpha)

    return input_differences


def search_five_round_differentials(start_alpha, diff_s_block_table, heys, threshold, cached_round_differences=None,
                                    permutation_cache=None):
    """
    Search for all high-probability 5-round output differences starting from one input difference.

    This function propagates the initial 16-bit input difference through five
    rounds of the Heys cipher differential model. At each round, it builds all
    possible output differences of the substitution layer, accumulates their
    probabilities, applies the permutation layer, and discards branches whose
    probability is below the given threshold. The function therefore performs
    a branch-and-bound style search for high-probability 5-round differentials.

    Parameters:
        start_alpha: A 16-bit input difference from which the differential search starts.
        diff_s_block_table: A 16x16 differential distribution table for one 4-bit S-box.
        heys: An instance of the Heys cipher that provides the permutation operation.
        threshold: The minimum probability required to keep a differential branch
                   after each round.
        cached_round_differences: An optional dictionary used to cache already
                                  computed substitution-layer transitions for
                                  16-bit input differences.
        permutation_cache: An optional list of precomputed permutation results
                           for all 16-bit values.

    Returns:
        A tuple in which the first element is the starting input difference
        start_alpha, and the second element is a dictionary mapping each
        reachable 16-bit output difference after five rounds to its
        accumulated differential probability.
    """
    if cached_round_differences is None:
        cached_round_differences = {}

    if permutation_cache is None:
        permutation_cache = [heys.permutation(x) for x in range(65536)]

    previous_round = {start_alpha: 1.0}

    for _ in range(5):
        current_round = {}

        for current_difference, current_probability in previous_round.items():
            if current_difference not in cached_round_differences:
                cached_round_differences[current_difference] = build_round_differences(
                    current_difference,
                    diff_s_block_table
                )

            next_differences = cached_round_differences[current_difference]

            for s_layer_output, transition_probability in next_differences.items():
                new_probability = current_probability * transition_probability

                if s_layer_output not in current_round:
                    current_round[s_layer_output] = new_probability
                else:
                    current_round[s_layer_output] += new_probability

        filtered_round = {}

        for s_layer_output, probability in current_round.items():
            if probability > threshold:
                permuted_output = permutation_cache[s_layer_output]
                filtered_round[permuted_output] = probability

        previous_round = filtered_round

    return start_alpha, previous_round


def search_all_five_round_differentials(diff_s_block_table, heys, threshold):
    """
    Search for high-probability 5-round differentials for all selected input differences.

    This function generates all initial 16-bit input differences with exactly
    one active non-zero nibble and runs the 5-round differential search for
    each of them. Shared caches are used to avoid repeated computation of
    substitution-layer transitions and permutation values during the search.

    Parameters:
        diff_s_block_table: A 16x16 differential distribution table for one 4-bit S-box.
        heys: An instance of the Heys cipher that provides the permutation operation.
        threshold: The minimum probability required to keep a differential branch
                   after each round.

    Returns:
        A list of tuples, where each tuple contains an initial input difference
        and a dictionary of reachable 5-round output differences together with
        their accumulated differential probabilities.
    """
    all_results = []
    input_differences = build_input_differences()

    shared_cache = {}
    permutation_cache = [heys.permutation(x) for x in range(65536)]

    for alpha in input_differences:
        result = search_five_round_differentials(
            start_alpha=alpha,
            diff_s_block_table=diff_s_block_table,
            heys=heys,
            threshold=threshold,
            cached_round_differences=shared_cache,
            permutation_cache=permutation_cache
        )
        all_results.append(result)

    return all_results


def print_differentials(data, mode="best_per_alpha", limit=10):
    """
    Print differential characteristics in one of two output formats.

    This function prints differential characteristics either as the best
    5-round differential for each input difference or as the top differential
    characteristics with the highest probabilities from a sorted list.

    Parameters:
        data: The input data to print. If mode is "best_per_alpha", this must
              be a list of tuples of the form (alpha, output_differences),
              where output_differences is a dictionary mapping output
              differences to probabilities. If mode is "top", this must be
              a list of tuples of the form ((alpha, beta), probability),
              sorted in descending order of probability.
        mode: A string that selects the output format. If "best_per_alpha",
              the function prints the best output difference for each input
              difference. If "top", the function prints the top differentials
              from the sorted list.
        limit: The maximum number of differentials to print when mode is "top".

    Returns:
        Nothing. The function only prints formatted differential information.
    """
    if mode == "best_per_alpha":
        for alpha, output_differences in data:
            if not output_differences:
                continue

            best_beta = max(output_differences, key=output_differences.get)
            best_probability = output_differences[best_beta]

            print(
                f"alpha = 0x{alpha:04X}, "
                f"beta = 0x{best_beta:04X}, "
                f"probability = {best_probability:.10f}"
            )

    elif mode == "top":
        for index, ((alpha, beta), probability) in enumerate(data[:limit], start=1):
            print(
                f"{index:2d}. "
                f"alpha = 0x{alpha:04X}, "
                f"beta = 0x{beta:04X}, "
                f"probability = {probability:.10f}"
            )


def sort_all_differentials(all_results):
    """
    Convert all differential search results into one sorted list.

    This function collects all pairs of input and output differences with
    their probabilities and sorts them in descending order of probability.

    Parameters:
        all_results: A list of tuples of the form
                     (alpha, {beta: probability, ...}).

    Returns:
        A list of tuples of the form ((alpha, beta), probability),
        sorted by probability in descending order.
    """
    all_differentials = []

    for alpha, beta_dict in all_results:
        for beta, probability in beta_dict.items():
            all_differentials.append(((alpha, beta), probability))

    all_differentials.sort(key=lambda item: item[1], reverse=True)

    return all_differentials
